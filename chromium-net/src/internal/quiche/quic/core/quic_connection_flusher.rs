// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

/// The current builder is QuicPacketCreator's pending packet. A change of
/// encryption level flushes it before another builder can observe its number.
/// Go keeps pointers to that packet and to the coalesced packet here; both are
/// reached through the connection.
pub(super) struct ScopedPacketFlusher<'a> {
    pub(super) conn: &'a QuicConnection,
    pub(super) active: bool,
    pub(super) handshake_packet_sent: bool,
    pub(super) sending_ping: Cell<bool>,
    pub(super) now: TimeTicks,
    pub(super) err: RefCell<Option<QuicError>>,
}

impl QuicConnection {
    pub(super) fn scoped_packet_flusher(&self, now: TimeTicks) -> ScopedPacketFlusher<'_> {
        let mut f = ScopedPacketFlusher {
            conn: self,
            active: false,
            handshake_packet_sent: self.handshake_packet_sent.get(),
            sending_ping: Cell::new(false),
            now,
            err: RefCell::new(None),
        };
        if !self.creator.flusher_attached.get() {
            f.active = true;
            self.creator.flusher_attached.set(true);
            self.coalesced_packet.borrow_mut().limit = self.max_packet_length() as u16;
        }
        f
    }

    /// The second result reports whether the packet has room for a frame.
    pub(super) fn start_packet(&self, level: EncryptionLevel, limit: usize) -> (PacketBuilder, bool) {
        let max_packet_length = self.max_packet_length();
        let n = self.creator.packet_number_length.get();
        let mut p = self.creator.start_packet(level, n, max_packet_length);
        if limit < p.limit && !p.set_soft_max_packet_length(limit) {
            return (PacketBuilder::default(), false);
        }
        let ok = p.packet_size() + min_plaintext_packet_size(n) <= p.max_plaintext_size;
        (p, ok)
    }

    pub(super) fn scoped_encryption_level_context(&self, level: EncryptionLevel) -> ScopedEncryptionLevelContext<'_> {
        let scope = ScopedEncryptionLevelContext {
            connection: self,
            latched_encryption_level: self.encryption_level.get(),
        };
        self.set_default_encryption_level(level);
        scope
    }
}

impl<'a> ScopedPacketFlusher<'a> {
    pub(super) fn current(&self) -> &'a CurrentPacket {
        &self.conn.creator.packet
    }

    /// SetDefaultEncryptionLevel flushes pending frames. The connected writer
    /// resumes at the same level after a full datagram or a second packet of
    /// that level. Only the last CRYPTO packet can share space with later data.
    pub(super) fn packet_at_level(&self, level: EncryptionLevel) -> Option<&'a CurrentPacket> {
        let conn = self.conn;
        let current = self.current();
        if self.err.borrow().is_some()
            || current.error().is_some()
            || conn.has_error()
            || !encryption_level_is_valid(level)
            || !conn.framer.has_encrypter(level)
        {
            return None;
        }
        if !current.is_empty() {
            if current.borrow().encryption_level == level {
                return Some(current);
            }
            if !self.flush_current_packet() {
                return None;
            }
        }
        let limit = {
            let coalesced = conn.coalesced_packet.borrow();
            if coalesced.direct.is_some()
                || (coalesced.length == 0
                    && !conn.buffered_packets.borrow().empty()
                    && !conn.in_probe_time_out.get()
                    && !self.sending_ping.get())
            {
                return None;
            }
            // QuicCoalescedPacket keeps separate ciphertexts and serializes them
            // by encryption level. An Initial ACK can therefore follow Handshake
            // data here. Only a second packet at the same level needs a new datagram.
            if coalesced.contains_packet_of_encryption_level(level) {
                return None;
            }
            coalesced.packet_length_limit(&conn.creator, level)?
        };
        let (mut p, ok) = conn.start_packet(level, limit);
        if !ok {
            return None;
        }
        p.delegate = Some(conn.weak_self.clone());
        p.now = self.now;
        current.set(p);
        Some(current)
    }

    pub(super) fn packet_for_data(&self, level: EncryptionLevel, typ: TransmissionType) -> Option<&'a CurrentPacket> {
        let p = self.packet_at_level(level)?;
        p.borrow_mut().set_transmission_type(typ);
        p.maybe_bundle_opportunistically();
        if p.error().is_some() || p.is_empty() {
            return None;
        }
        Some(p)
    }

    pub(super) fn application_packet(&self, typ: TransmissionType) -> Option<&'a CurrentPacket> {
        if !self.conn.visitor().crypto_stream.encryption_established.get() {
            return None;
        }
        self.packet_for_data(self.conn.framer.get_encryption_level_to_send_application_data(), typ)
    }

    pub(super) fn flush_current_packet(&self) -> bool {
        if self.err.borrow().is_some() {
            return false;
        }
        match self.current().flush_current_packet(self.conn, self.now) {
            Ok(()) => true,
            Err(err) => {
                *self.err.borrow_mut() = Some(err);
                false
            }
        }
    }

    /// Finish the outer ScopedPacketFlusher. A continuation still belongs to the
    /// same ConsumeData or WritePendingCryptoRetransmission call.
    pub(super) fn clear(&self) {
        if !self.active {
            return;
        }
        self.detach();
        self.current().set(PacketBuilder::default());
    }

    pub(super) fn detach(&self) {
        if !self.active {
            return;
        }
        self.conn.creator.flusher_attached.set(false);
        self.conn.pending_retransmission_alarm.set(false);
        self.conn.coalesced_packet.borrow_mut().clear();
    }

    /// Chromium calls SendConnectionClosePacket inside frame processing. Go
    /// propagates the failure to the reader first. Keep the partly built packet,
    /// including a nested bundle delayed by a previous asynchronous socket write.
    pub(super) fn prepare_for_connection_close(&self) {
        let conn = self.conn;
        let s = conn.visitor();
        if conn.flusher.before_control.get() != 0 && !conn.creator.has_pending_frames() {
            if let Some(p) = self.packet_at_level(EncryptionLevel::Application) {
                // The final datagram owns separate storage. writeClosingPackets
                // drains a previous submission before handing this one to UDP.
                // The buffered QPACK instructions only populate this datagram.
                if let Some(writer) = conn.writer() {
                    if writer.is_write_blocked() && !writer.retry_timer.is_running() {
                        p.borrow_mut().delegate = None;
                    }
                }
                let bundled = conn.flusher.flush_direct_writes(p);
                p.borrow_mut().delegate = Some(conn.weak_self.clone());
                if bundled {
                    s.control_frame_manager.write_buffered_frames(Some(p));
                }
            }
        }
        if conn.creator.has_pending_frames() {
            self.detach();
        } else {
            self.clear();
        }
    }

    /// Release the packet scope after a UDP read or a deferred decryption pass.
    /// The socket can still be busy with the previous datagram.
    pub(super) fn finish_receive(
        &self,
        writer: &ChromiumPacketWriter,
        result: Result<(), QuicError>,
    ) -> Result<(), QuicError> {
        if let Err(err) = result {
            let local_close = err.connection().is_some_and(|close_frame| !close_frame.remote);
            if local_close && !self.conn.silent.get() && self.current().error().is_none() {
                self.prepare_for_connection_close();
                return Err(err);
            }
            self.clear();
            return Err(err);
        }
        self.submit(Some(writer))
    }

    pub(super) fn submit(&self, writer: Option<&ChromiumPacketWriter>) -> Result<(), QuicError> {
        let wire = self.flush()?;
        if !wire.is_empty() {
            if let Some(writer) = writer {
                writer.write_packet(wire);
            }
        }
        Ok(())
    }

    /// Returns the datagram to write, or an empty one.
    pub(super) fn flush(&self) -> Result<Vec<u8>, QuicError> {
        if !self.active {
            return match &*self.err.borrow() {
                Some(err) => Err(err.clone()),
                None => Ok(Vec::new()),
            };
        }
        let result = self.flush_active();
        self.clear();
        result
    }

    fn flush_active(&self) -> Result<Vec<u8>, QuicError> {
        let conn = self.conn;
        conn.check_error()?;
        let at = conn.received.borrow().get_earliest_ack_timeout();
        if !at.is_null() {
            if expired(at, self.now) && !conn.can_write(NO_RETRANSMITTABLE_DATA, self.now) {
                conn.ack_alarm.set(TimeTicks::default());
            } else if conn.ack_alarm.get().is_null() || conn.ack_alarm.get() > at {
                update_alarm(&conn.ack_alarm, at, TimeDelta::default());
            }
        }
        if expired(conn.ack_alarm.get(), self.now) {
            if expired(conn.send_alarm.get(), self.now) {
                conn.ack_alarm.set(TimeTicks::default());
            } else {
                conn.send_all_pending_acks(self);
            }
        }
        if !conn.flusher.continuing.get() && conn.buffered_packets.borrow().empty() {
            conn.maybe_coalesce_packet_of_higher_space(self.now);
            conn.check_error()?;
        }
        if !self.flush_current_packet() {
            return Err(self.err.borrow().clone().expect("the flush failed"));
        }
        conn.creator.flusher_attached.set(false);
        let mut wire = conn.flush_coalesced_packet()?;
        if wire.is_empty() && !conn.is_writer_blocked() {
            wire = conn.write_queued_packets();
        }
        if !self.handshake_packet_sent && conn.handshake_packet_sent.get() {
            conn.visitor().crypto_stream.on_handshake_packet_sent(self.now);
        }
        if !conn.flusher.continuing.get() {
            conn.check_if_application_limited();
        }
        if conn.pending_retransmission_alarm.get() {
            conn.set_retransmission_alarm(self.now);
            conn.pending_retransmission_alarm.set(false);
        }
        Ok(wire)
    }
}

/// Changing levels flushes pending frames on entry and again on return.
/// A nested ScopedPacketFlusher stays attached to its caller's datagram.
pub(super) struct ScopedEncryptionLevelContext<'a> {
    connection: &'a QuicConnection,
    latched_encryption_level: EncryptionLevel,
}

impl ScopedEncryptionLevelContext<'_> {
    pub(super) fn restore(&self) {
        if self.connection.has_error() && !self.connection.sending_connection_close.get() {
            return;
        }
        self.connection.set_default_encryption_level(self.latched_encryption_level);
    }
}

/// Whether two optional handles name the same object, as `==` does for Go pointers.
pub(super) fn same_object<T: ?Sized>(a: Option<&Rc<T>>, b: Option<&Rc<T>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Rc::ptr_eq(a, b),
        _ => false,
    }
}
