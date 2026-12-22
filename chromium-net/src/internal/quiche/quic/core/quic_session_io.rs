// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Host-loop counterpart of internal/quiche/quic/core/quic_session_io.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{Poll, Waker};

use super::*;
use crate::internal::base::{SingleThreadTaskRunner, TimeDelta, TimeTicks};

const CLOSE_WRITE_DEADLINE: TimeDelta = TimeDelta::from_milliseconds(200);
const CLOSE_WATCHDOG: TimeDelta = TimeDelta::from_milliseconds(300);

/// SessionIO is owned by the client sequence. A host waker only signals.
/// Socket completions can share a pending pump.
/// Alarm callbacks run as separate tasks on the same sequence.
pub(super) struct SessionIO {
    pub(super) runner: Rc<SingleThreadTaskRunner>,
    pub(super) scheduled: Cell<bool>,
    pub(super) woken: Cell<bool>,
    pub(super) initial: Rc<ChromiumPacketReader>,
    pub(super) pending: RefCell<SessionCompletions>,
    pub(super) on_connect: RefCell<Option<CompletionOnceCallback>>,
}

impl SessionIO {
    pub(super) fn new(runner: Rc<SingleThreadTaskRunner>, initial: Rc<ChromiumPacketReader>) -> Rc<SessionIO> {
        Rc::new(SessionIO {
            runner,
            scheduled: Cell::default(),
            woken: Cell::default(),
            initial,
            pending: RefCell::default(),
            on_connect: RefCell::default(),
        })
    }
}

/// The done channel of Go.
#[derive(Default)]
pub struct SessionDone {
    done: Cell<bool>,
    waiting: RefCell<Vec<Waker>>,
}

impl SessionDone {
    pub fn close(&self) {
        self.done.set(true);
        for waker in self.waiting.take() {
            waker.wake();
        }
    }

    pub fn is_closed(&self) -> bool {
        self.done.get()
    }

    pub async fn wait(&self) {
        poll_fn(|cx| {
            if self.done.get() {
                return Poll::Ready(());
            }
            let mut waiting = self.waiting.borrow_mut();
            if !waiting.iter().any(|waker| waker.will_wake(cx.waker())) {
                waiting.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

/// A write completion can arrive alongside a read or a path probe.
#[derive(Default)]
pub(super) struct SessionCompletions {
    /// The datagram is in the buffer of this reader.
    pub(super) incoming: Option<(Rc<ChromiumPacketReader>, DatagramRead)>,
    pub(super) written: Option<DatagramWrite>,
    /// A finished dial, None inside when it failed.
    pub(super) probe_dialed: Option<Option<HostDatagramConn>>,
    pub(super) probe_written: Option<DatagramWrite>,
}

impl SessionCompletions {
    fn is_empty(&self) -> bool {
        self.incoming.is_none()
            && self.written.is_none()
            && self.probe_dialed.is_none()
            && self.probe_written.is_none()
    }

    /// The reader is still inside its packet and time budget.
    fn is_reading_burst(&self) -> bool {
        self.incoming.as_ref().is_some_and(|(reader, _)| reader.num_packets_read.get() != 0)
    }
}

/// Slot changes within one synchronous packet burst are deferred until
/// the flusher yields. Socket writers and connection IDs own their timers.
impl QuicConnection {
    pub(super) fn alarm_deadlines_for_writer(&self, write_blocked: bool) -> [TimeTicks; ALARM_SLOT_COUNT] {
        let mut deadlines = self.alarm_deadlines();
        if write_blocked {
            // OnCanWrite handles overdue ACKs once the socket unblocks.
            deadlines[AlarmSlot::SendSlot as usize] = TimeTicks::default();
            deadlines[AlarmSlot::AckSlot as usize] = TimeTicks::default();
        }
        deadlines
    }
}

impl Session {
    pub(super) fn events(&self) -> Option<Rc<SessionIO>> {
        self.events.borrow().clone()
    }

    pub(super) fn signal(&self) {
        if let Some(events) = self.events() {
            events.woken.set(true);
            if !events.scheduled.replace(true) {
                self.post_pump_io(&events.runner);
            }
        }
    }

    /// `s.signal` as a callback of a reader or a writer.
    pub(super) fn signal_callback(&self) -> Rc<dyn Fn()> {
        let weak = self.weak_self.clone();
        Rc::new(move || {
            if let Some(s) = weak.upgrade() {
                s.signal();
            }
        })
    }

    fn post_pump_io(&self, runner: &SingleThreadTaskRunner) {
        let weak = self.weak_self.clone();
        runner.post_task(Box::new(move || {
            if let Some(s) = weak.upgrade() {
                s.pump_io();
            }
        }));
    }

    /// While processing a burst keep the pump scheduled. A host waker that
    /// fires in the middle of a packet cannot get ahead of that packet's tasks.
    fn yield_io(&self, io: &SessionIO) {
        io.scheduled.set(false);
        if io.woken.get() {
            self.signal();
        }
    }

    /// An alarm fires on its own selected turn, even when a socket completion
    /// has already queued the next packet pump.
    pub(super) fn on_alarm(&self) {
        if !self.has_error() {
            if let Err(err) = self.fire_alarms(TimeTicks::now(), self.writer().as_deref()) {
                self.fail(err, self.silent.get());
            }
        }
        self.resume_io();
    }

    pub(super) fn on_retire_connection_id_alarm(&self) {
        if !self.has_error() {
            self.on_peer_issued_connection_id_retired();
        }
        self.resume_io();
    }

    pub(super) fn on_path_validation_retry(&self) {
        if !self.has_error() {
            if let Some(m) = self.migration() {
                m.validator.on_retry_timeout(TimeTicks::now());
            }
        }
        self.resume_io();
    }

    pub(super) fn resume_io(&self) {
        if let Some(io) = self.events() {
            if !io.scheduled.replace(true) {
                self.pump_io();
            }
        }
    }

    /// SetOnClosed installs the protocol callback before starting I/O. It
    /// runs at connection teardown, before the current packet task yields.
    /// Done is separate and joins the host socket after the final write.
    pub fn set_on_closed(&self, callback: Rc<dyn Fn()>) {
        *self.on_closed.borrow_mut() = Some(callback);
    }

    async fn close_local(&self, e: ConnectionError) {
        if self.request_close_with_error(e) {
            // Give the close packets a shorter time than a protocol failure.
            self.start_close_watchdog(CLOSE_WRITE_DEADLINE);
        }
        self.done().await;
    }

    /// Reports whether the packet loop still has to close the socket.
    fn request_close_with_error(&self, e: ConnectionError) -> bool {
        self.fail(e.into(), false);
        if self.io_running.get() {
            return true;
        }
        let Some(reader) = self.reader.take() else {
            return false;
        };
        // CreateSessionComplete failed or the attempt was abandoned before
        // CryptoConnect installed its event loop. Close owns teardown here.
        self.migration.take();
        // A constructor can relinquish the socket before Initialize binds a visitor.
        if self.try_visitor().is_some() {
            self.tear_down_local_connection_state();
        } else {
            self.crypto_stream.close();
        }
        let s = self.strong();
        let cleanup = move || {
            reader.close_socket();
            reader.stop_reading();
            s.done.close();
        };
        let on_closed = self.on_closed.borrow().clone();
        let runner = self.alarm_factory.borrow().task_runner.clone();
        match (on_closed, runner) {
            (Some(on_closed), Some(runner)) => {
                runner.post_task(Box::new(move || on_closed()));
                runner.post_task(Box::new(cleanup));
            }
            _ => cleanup(),
        }
        false
    }

    /// RequestClose never waits for this sequence's next packet pump or for
    /// the host to close the socket. The close watchdog bounds blocked writes.
    pub fn request_close(&self, code: u32, reason: &str) {
        self.request_close_with_error(ConnectionError::new(code, reason));
    }

    pub async fn close_with_quic_error(&self, code: u32, reason: &str) {
        self.close_local(ConnectionError::new(code, reason)).await;
    }

    pub async fn close(&self) {
        self.close_local(new_connection_close_frame(Q_NO_ERROR, 0, "Connection closed by application", 0)).await;
    }

    /// The initial pump cannot run until CryptoConnect has returned, even if
    /// the first datagram is ready.
    pub(super) fn start_io(&self, events: &Rc<SessionIO>) {
        events.scheduled.set(true);
        *self.events.borrow_mut() = Some(events.clone());
        let reader = &events.initial;
        reader.start_read_loop(Some(&events.runner), self.signal_callback());
        let writer =
            ChromiumPacketWriter::new(reader.socket.clone(), Some(events.runner.clone()), self.signal_callback());
        *self.writer.borrow_mut() = Some(writer);
        self.post_pump_io(&events.runner);
    }

    /// The attempt that called CryptoConnect gave up.
    pub fn cancel_crypto_connect(&self, err: QuicError) {
        self.fail(err, true);
    }

    /// The attempt can immediately activate the session and allocate streams.
    pub(super) fn run_connect_callback(&self) {
        let done = self.events().and_then(|io| io.on_connect.take());
        if let Some(done) = done {
            done(Ok(()));
        }
    }

    /// Run a synchronous read burst on the current stack. The next pending
    /// operation, packet/time budget or blocked writer returns control to the
    /// same task queue used by the other sessions and the tunnel callbacks.
    pub(super) fn pump_io(&self) {
        let Some(io) = self.events() else {
            return;
        };
        io.woken.set(false);
        let mut completed = io.pending.take();
        if completed.is_empty() {
            completed = self.poll_completions(&io.initial);
        }
        loop {
            let write_ready = completed.written.is_some();
            self.dispatch_completions(completed);
            let now = TimeTicks::now();
            if self.migration.borrow().is_some() {
                self.finish_migration_events(now);
            }
            if !self.has_error() {
                self.resume_packet_writes(now, !write_ready);
            }
            if self.has_error() {
                let events = self.events.take();
                drop(events);
                self.close_session(now, &io);
                return;
            }
            let write_blocked = self.is_writer_blocked();
            let alarms = self.alarms.borrow().clone();
            alarms.reschedule_underlying_alarms(TimeTicks::now(), self.alarm_deadlines_for_writer(write_blocked));
            let continuing = self.flusher.continuing.get() || !self.buffered_packets.borrow().empty();

            completed = self.poll_completions(&io.initial);
            if completed.is_reading_burst() {
                continue;
            }
            if !completed.is_empty() {
                *io.pending.borrow_mut() = completed;
                self.signal();
            } else if continuing && !self.is_writer_blocked() {
                self.signal();
            }
            self.yield_io(&io);
            return;
        }
    }

    pub(super) fn resume_packet_writes(&self, now: TimeTicks, writable: bool) {
        let Some(writer) = self.writer() else {
            return;
        };
        if writer.retry_timer.is_running() {
            self.pause_stream_writes();
        } else if writable {
            if let Err(err) = self.write_if_not_blocked(Some(&writer), now) {
                self.fail(err, self.silent.get());
            }
        }
    }

    /// Copy the active writer before CloseConnection clears connection state.
    /// The last writes finish in a task of their own.
    fn close_session(&self, now: TimeTicks, io: &SessionIO) {
        // Failed attempts must not publish their result while the host can
        // still send the Initial flight or hold the abandoned UDP socket.
        let done = io.on_connect.take();
        let err = self.check_error();
        let writer = self.writer();
        let closing = self.close_connection(now);
        if let Some(writer) = &writer {
            writer.retry_timer.stop();
            writer.runner.take();
        }
        let migration = self.migration.take();
        if let Some(migration) = &migration {
            if let Some(path) = migration.validator.path() {
                migration.validator.retry_timer.cancel();
                path.writer.retry_timer.stop();
            }
        }
        let reader = self.reader.take();
        self.io_running.set(false);
        let on_closed = self.on_closed.borrow().clone();
        if let Some(on_closed) = on_closed {
            on_closed();
        }
        let s = self.strong();
        let task = io.runner.spawn_host(async move {
            if let Some(writer) = &writer {
                writer.write_closing_packets(closing).await;
            }
            s.close_watchdog.stop();
            if let Some(migration) = migration {
                migration.close();
            }
            if let Some(reader) = &reader {
                reader.close_socket();
            }
            if let Some(writer) = writer {
                writer.on_socket_closed();
            }
            if let Some(reader) = reader {
                reader.stop_reading();
            }
            s.done.close();
            if let Some(done) = done {
                done(err);
            }
        });
        task.detach();
    }

    pub(super) fn dispatch_completions(&self, completed: SessionCompletions) {
        // ClosedStreamsCleanUpDelegate runs on a later event loop turn.
        // Keep streams alive until the synchronous read burst has ended.
        if !self.closed_streams.borrow().is_empty() && !completed.is_reading_burst() {
            self.clean_up_closed_streams();
        }
        if let (Some(written), Some(writer)) = (completed.written, self.writer()) {
            writer.dispatch_write_complete(self, written);
        }
        if let Some(wire) = completed.probe_dialed {
            self.finish_start_probing(wire, TimeTicks::now());
        }
        if let (Some(written), Some(migration)) = (completed.probe_written, self.migration()) {
            migration.validator.on_probe_write_complete(written);
        }
        if let Some((reader, incoming)) = completed.incoming {
            reader.on_read_complete(self, incoming, TimeTicks::now());
        }
    }

    pub(super) fn poll_completions(&self, reader: &Rc<ChromiumPacketReader>) -> SessionCompletions {
        // A completion already available on this turn can resume a
        // ConsumeData call immediately. Otherwise keep dispatching reads,
        // alarms and cancellation while the socket owns the packet.
        let mut completed = SessionCompletions {
            written: self.writer().and_then(|writer| writer.take_completed()),
            ..Default::default()
        };
        let now = TimeTicks::now();
        let Some(m) = self.migration() else {
            completed.incoming = reader.read_if_ready(now).map(|incoming| (reader.clone(), incoming));
            return completed;
        };
        completed.probe_dialed = m.dial_ready.take();
        if completed.probe_dialed.is_some() {
            return completed;
        }
        completed.probe_written = m.validator.path().and_then(|path| path.writer.take_completed());
        if completed.probe_written.is_some() {
            return completed;
        }
        completed.incoming = m.read_if_ready(now, reader);
        completed
    }

    pub(super) fn fail(&self, err: QuicError, silent: bool) {
        if self.has_error() {
            return;
        }
        *self.err.borrow_mut() = Some(err);
        self.silent.set(silent);
        // The active socket may need the pending dial canceled to close.
        if let Some(m) = self.migration() {
            let dial = m.cancel_dial.borrow_mut().take();
            drop(dial);
        }
        if self.io_running.get() {
            // Datagram adapters may be layered over a stream that blocks even on
            // writes. Enforce termination for asynchronous protocol failures as
            // well as for an explicit local Close.
            self.start_close_watchdog(CLOSE_WATCHDOG);
        }
        self.signal();
    }

    fn start_close_watchdog(&self, delay: TimeDelta) {
        let (Some(reader), Some(runner)) = (self.reader(), self.alarm_factory.borrow().task_runner.clone()) else {
            return;
        };
        self.close_watchdog.start(&runner, delay, Box::new(move || reader.close_socket()));
    }

    /// Resolves once the session has released its sockets.
    pub async fn done(&self) {
        self.done.wait().await
    }

    pub fn is_done(&self) -> bool {
        self.done.is_closed()
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local.get()
    }

    pub fn error(&self) -> Option<QuicError> {
        self.err.borrow().clone()
    }

    pub fn early_application_state(&self) -> Option<Vec<u8>> {
        self.crypto_stream.early_state.borrow().clone()
    }

    /// OpenStaticStream runs during QuicSpdySession::Initialize, before
    /// CryptoConnect starts the packet loop. The caller owns the session
    /// until all three streams have been activated.
    pub fn open_static_stream(&self, stream_type: u64) -> Option<Rc<Stream>> {
        if !self.can_open_next_outgoing_unidirectional_stream() {
            return None;
        }
        let stream = Stream::new(self.get_next_outgoing_unidirectional_stream_id(), self, true);
        stream.static_type.set(stream_type);
        self.activate_stream(&stream);
        Some(stream)
    }

    pub(super) fn on_alps_data(&self, data: &[u8]) -> Result<(), QuicError> {
        let Some(app) = self.application() else {
            return Ok(());
        };
        let detail = app.on_alps_data(data);
        self.check_error()?;
        if !detail.is_empty() {
            let details = format!("Error processing ALPS data: {detail}");
            return Err(new_connection_close_frame(Q_HANDSHAKE_FAILED, 0, details, 0).into());
        }
        Ok(())
    }

    pub fn early_data_accepted(&self) -> bool {
        self.crypto_stream.early_accepted.get()
    }

    pub fn set_application_state(&self, data: &[u8]) {
        if !self.has_error() {
            self.crypto_stream.set_server_application_state_for_resumption(data);
        }
    }
}

/// ClientApplication receives the QuicSpdySession callbacks. These may
/// reenter the transport, which holds no borrow while it calls them.
pub trait ClientApplication {
    fn resume_application_state(&self, state: &[u8]) -> bool;
    fn on_alps_data(&self, data: &[u8]) -> String;
    fn on_zero_rtt_rejected(&self);
    fn on_datagram_received(&self, datagram: &[u8]) -> Result<(), QuicError>;
    fn on_stream_reset(&self, stream: &Rc<Stream>);
    fn process_read_unidirectional_pending_stream(
        &self,
        stream_type: u64,
        pending: &Rc<Stream>,
    ) -> Result<Option<OnDataAvailable>, QuicError>;
    fn maybe_bundle_opportunistically(&self);
    fn send_initial_data(&self) -> Result<(), QuicError>;
}
