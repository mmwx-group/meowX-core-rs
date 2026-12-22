// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;

use super::*;
use crate::internal::base::{HostTask, TimeTicks};
use crate::internal::net::base::{error_to_string, ERR_NETWORK_CHANGED};

pub(super) const MAX_READERS_PER_QUIC_SESSION: usize = 5;

/// Opens another socket to the proxy address that the host resolved itself.
pub type Redial = Rc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<HostDatagramConn>>>>>;

pub(super) struct PathValidationContext {
    pub(super) reader: Rc<ChromiumPacketReader>,
    pub(super) writer: Rc<ChromiumPacketWriter>,
    pub(super) self_address: Cell<Option<SocketAddr>>,
    pub(super) preferred: bool,
    pub(super) validated: Cell<bool>,
    pub(super) response_packet: Cell<u64>,
    pub(super) wrote_challenge: Cell<bool>,
    pub(super) pending_response: RefCell<Option<Vec<u8>>>,
}

impl PathValidationContext {
    pub(super) fn new(
        reader: Rc<ChromiumPacketReader>,
        writer: Rc<ChromiumPacketWriter>,
        self_address: Option<SocketAddr>,
        preferred: bool,
    ) -> Rc<PathValidationContext> {
        Rc::new(PathValidationContext {
            reader,
            writer,
            self_address: Cell::new(self_address),
            preferred,
            validated: Cell::default(),
            response_packet: Cell::default(),
            wrote_challenge: Cell::default(),
            pending_response: RefCell::default(),
        })
    }

    pub(super) fn challenge_write_pending(&self) -> bool {
        self.wrote_challenge.get() && self.writer.is_write_blocked()
    }

    pub(super) fn close(&self) {
        self.reader.close_socket();
        self.writer.on_socket_closed();
        self.reader.join();
    }
}

pub(super) struct ClientMigration {
    pub(super) peer: SocketAddr,
    pub(super) redial: Redial,
    /// The finished dial, None inside when it failed.
    pub(super) dial_ready: RefCell<Option<Option<HostDatagramConn>>>,
    /// Dropping the task cancels the dial.
    pub(super) cancel_dial: RefCell<Option<HostTask>>,
    pub(super) preferred: Cell<bool>,
    pub(super) validator: PathValidator,
    pub(super) alternative: RefCell<ConnectionIDData>,
    pub(super) receiving: RefCell<Option<Rc<ChromiumPacketReader>>>,
    pub(super) original: RefCell<Option<Rc<PathValidationContext>>>,
    pub(super) paths: RefCell<Vec<Rc<PathValidationContext>>>,
    pub(super) send_packet_after_migration: Cell<bool>,
    pub(super) next_reader: Cell<usize>,
}

/// netip.AddrPort.Addr, which includes the zone.
fn address(endpoint: SocketAddr) -> (IpAddr, u32) {
    match endpoint {
        SocketAddr::V4(v4) => ((*v4.ip()).into(), 0),
        SocketAddr::V6(v6) => ((*v6.ip()).into(), v6.scope_id()),
    }
}

impl Session {
    /// SetPortMigrationDialer is called once before StartReading. The host binds
    /// redial to the proxy address returned by its own resolver. No address from
    /// a packet, transport parameter or session ticket can reach that callback.
    pub fn set_port_migration_dialer(&self, endpoint: SocketAddr, redial: Redial) {
        if self.pool.is_none()
            || !self.session_key.proxy_chain.is_direct()
            || self.has_error()
            || self.reader().map_or(true, |reader| reader.started.get())
            || self.io_running.get()
            || self.migration().is_some()
            || endpoint.port() == 0
            || self.remote != Some(endpoint)
            || self.local.get().map_or(true, |local| local.port() == 0)
        {
            return;
        }
        *self.migration.borrow_mut() = Some(Rc::new(ClientMigration {
            peer: endpoint,
            redial,
            dial_ready: RefCell::default(),
            cancel_dial: RefCell::default(),
            preferred: Cell::default(),
            validator: PathValidator::new(self),
            alternative: RefCell::default(),
            receiving: RefCell::default(),
            original: RefCell::default(),
            paths: RefCell::default(),
            send_packet_after_migration: Cell::default(),
            next_reader: Cell::default(),
        }));
    }

    pub(super) fn on_server_preferred_address_available(&self, address: SocketAddr) {
        // Server-directed address or port changes are outside the host's
        // authorization. Only an exact match may probe a new local port.
        if self.migration().map_or(true, |m| m.peer != address) {
            return;
        }
        self.start_probing(true);
    }

    pub(super) fn on_path_degrading(&self) {
        if self.migration().is_none()
            || !self.is_handshake_confirmed()
            || self.connection_migration_disabled.get()
        {
            return;
        }
        self.start_probing(false);
    }

    fn start_probing(&self, preferred: bool) {
        let Some(m) = self.migration() else {
            return;
        };
        let Some(io) = self.events() else {
            return;
        };
        if self.has_error() || m.cancel_dial.borrow().is_some() || m.validator.path().is_some() {
            return;
        }
        m.preferred.set(preferred);
        let dial = (m.redial)();
        let weak = self.weak_self.clone();
        let task = io.runner.spawn_host(async move {
            let wire = dial.await.ok();
            // Once queued, shutdown owns even a dial result that has not
            // yet reached the sequence.
            if let Some(s) = weak.upgrade() {
                if let Some(m) = s.migration() {
                    *m.dial_ready.borrow_mut() = Some(wire);
                    s.signal();
                }
            }
        });
        *m.cancel_dial.borrow_mut() = Some(task);
    }

    pub(super) fn finish_start_probing(&self, wire: Option<HostDatagramConn>, now: TimeTicks) {
        let Some(m) = self.migration() else {
            return;
        };
        let task = m.cancel_dial.borrow_mut().take();
        drop(task);
        let Some(wire) = wire else {
            return;
        };
        let current = self.self_address.get();
        let acceptable = wire.local_addr.zip(current).is_some_and(|(local, current)| {
            local.port() != 0 && address(local) == address(current) && local.port() != current.port()
        });
        if self.has_error() || wire.remote_addr != Some(m.peer) || !acceptable {
            return;
        }
        let self_address = wire.local_addr;
        let socket = DatagramSocket::new(wire);
        let runner = self.alarm_factory.borrow().task_runner.clone();
        let writer = ChromiumPacketWriter::new(socket.clone(), runner.clone(), self.signal_callback());
        let reader = ChromiumPacketReader::new(socket);
        reader.start_read_loop(runner.as_ref(), self.signal_callback());
        self.validate_path(&PathValidationContext::new(reader, writer, self_address, m.preferred.get()), now);
    }

    pub(super) fn on_path_validation_success(&self, path: &Rc<PathValidationContext>, now: TimeTicks) {
        if let Some(m) = self.migration() {
            m.validator.reset_path_validation();
        }
        if path.preferred {
            self.stats.server_preferred_address_validated.set(true);
        } else if self.get_num_active_streams() + self.num_draining_streams.get() == 0 {
            self.on_path_validation_failure_at_client(path);
            let details = error_to_string(ERR_NETWORK_CHANGED).to_string();
            let mut e =
                new_connection_close_frame(Q_CONNECTION_MIGRATION_NO_MIGRATABLE_STREAMS, 0, details, 0);
            e.cause = Some(QuicError::Net(ERR_NETWORK_CHANGED));
            self.fail(e.into(), false);
            return;
        }
        self.migrate_to_socket(path, now);
    }

    fn migrate_to_socket(&self, path: &Rc<PathValidationContext>, now: TimeTicks) {
        let Some(m) = self.migration() else {
            return;
        };
        if m.paths.borrow().len() + 1 >= MAX_READERS_PER_QUIC_SESSION || self.has_error() {
            self.on_path_validation_failure_at_client(path);
            return;
        }
        // v154 would promote an empty CID when both IDs were retired
        // and only the default path got a replacement. Keep that path.
        if self.peer_issued_cid_manager.borrow().limit != 0 && m.alternative.borrow().connection_id.is_empty() {
            self.on_path_validation_failure_at_client(path);
            return;
        }
        let old_writer = self.writer();
        path.writer.force_write_blocked.set(true);
        if let Err(err) = self.migrate_path(&m, path, now) {
            self.on_path_validation_failure_at_client(path);
            self.fail(err, false);
            return;
        }
        if let Some(old_writer) = &old_writer {
            old_writer.retry_timer.stop();
        }
        if m.original.borrow().is_none() {
            if let Some((reader, writer)) = self.reader().zip(old_writer) {
                *m.original.borrow_mut() = Some(PathValidationContext::new(reader, writer, None, false));
            }
        }
        m.paths.borrow_mut().push(path.clone());
        self.local.set(path.reader.socket.local_addr);
        *self.reader.borrow_mut() = Some(path.reader.clone());
    }

    pub(super) fn write_to_new_socket(&self, now: TimeTicks) {
        let (Some(m), Some(writer)) = (self.migration(), self.writer()) else {
            return;
        };
        let Some(path) = m.paths.borrow().last().cloned() else {
            return;
        };
        if !Rc::ptr_eq(&path.writer, &writer) {
            path.pending_response.take();
            return;
        }
        m.send_packet_after_migration.set(true);
        writer.force_write_blocked.set(false);
        // Only the just-promoted socket may answer the deferred challenge.
        if let Some(data) = path.pending_response.take() {
            if !self.has_error() && !writer.is_write_blocked() {
                let flusher = self.scoped_packet_flusher(now);
                self.send_path_response(&data);
                if let Err(err) = flusher.submit(Some(&writer)) {
                    self.fail(err, false);
                }
            }
        }
        if !writer.is_write_blocked() && !self.has_error() {
            self.on_write_unblocked(now);
        }
    }

    pub(super) fn on_probe_events(&self, now: TimeTicks) {
        let Some(path) = self.migration().and_then(|m| m.validator.path()) else {
            return;
        };
        if !path.writer.is_write_blocked() {
            if let Some(response) = path.pending_response.take() {
                self.write_path_probe(Some(&path), F_PATH_RESPONSE, &response, now);
            }
        }
        if path.validated.get() && !path.challenge_write_pending() {
            self.on_path_validation_success(&path, now);
        }
    }

    /// WriteToNewSocket runs after the packet callback, even when a later
    /// frame in the same packet has already closed the migrated connection.
    pub(super) fn finish_migration_events(&self, now: TimeTicks) {
        if !self.has_error() {
            self.on_probe_events(now);
        }
        if self.writer().is_some_and(|writer| writer.force_write_blocked.get()) {
            self.write_to_new_socket(now);
        }
    }
}

impl ClientMigration {
    pub(super) fn read_if_ready(
        &self,
        now: TimeTicks,
        initial: &Rc<ChromiumPacketReader>,
    ) -> Option<(Rc<ChromiumPacketReader>, DatagramRead)> {
        let mut readers = vec![initial.clone()];
        readers.extend(self.paths.borrow().iter().map(|path| path.reader.clone()));
        // Dispatch each socket independently. A later ACK on the default path
        // can advance the receive window past a reply already read here.
        if let Some(probe) = self.validator.path() {
            readers.push(probe.reader.clone());
        }
        // StartReading can dispatch a burst synchronously. On a pending read
        // or a yield, give the other sockets' posted callbacks a turn.
        for _ in 0..readers.len() {
            if self.next_reader.get() >= readers.len() {
                self.next_reader.set(0);
            }
            let reader = &readers[self.next_reader.get()];
            let data = reader.read_if_ready(now);
            if data.is_none() || reader.num_packets_read.get() == 0 {
                self.next_reader.add(1);
            }
            if let Some(data) = data {
                return Some((reader.clone(), data));
            }
        }
        None
    }

    pub(super) fn close(&self) {
        self.dial_ready.take();
        if let Some(path) = self.validator.path() {
            path.close();
        }
        let Some(original) = self.original.borrow().clone() else {
            return;
        };
        // Close readers in registration order. The session owns the final
        // reader and its active writer, even if no migration took place.
        original.close();
        let paths = self.paths.borrow().clone();
        for path in &paths[..paths.len() - 1] {
            path.close();
        }
    }
}
