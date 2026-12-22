// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::TimeTicks;

impl QuicConnection {
    pub(super) fn validate_path(&self, path: &Rc<PathValidationContext>, now: TimeTicks) {
        let Some(m) = self.visitor().migration() else {
            return;
        };
        m.validator.cancel_path_validation();
        if self.peer_issued_cid_manager.borrow().limit != 0 {
            let next = self.peer_issued_cid_manager.borrow_mut().consume_one_unused_connection_id();
            let Some(next) = next else {
                self.on_path_validation_failure_at_client(path);
                return;
            };
            *m.alternative.borrow_mut() = next;
        }
        self.stats.num_client_probing_attempts.add(1);
        m.validator.start_path_validation(path.clone(), now);
    }

    pub(super) fn on_path_validation_failure_at_client(&self, path: &PathValidationContext) {
        path.writer.retry_timer.stop();
        if let Some(m) = self.visitor().migration() {
            *m.alternative.borrow_mut() = ConnectionIDData::default();
        }
        self.retire_peer_issued_connection_ids_no_longer_on_path();
        // Validation can fail in a read callback. Retire the path now.
        path.reader.stopped.set(true);
        path.close();
    }

    pub(super) fn send_path_challenge(&self, path: &PathValidationContext, data: &[u8], now: TimeTicks) -> bool {
        if self.framer.has_encrypter(EncryptionLevel::Application) && !path.writer.is_write_blocked() {
            self.write_path_probe(Some(path), F_PATH_CHALLENGE, data, now);
        }
        !self.has_error()
    }

    pub(super) fn write_path_probe(
        &self,
        path: Option<&PathValidationContext>,
        frame_type: u64,
        data: &[u8],
        now: TimeTicks,
    ) -> bool {
        // ScopedPeerAddressContext substitutes the alternative connection ID
        // for this packet only. It never selects a new network destination.
        let saved = self.creator.server_id.borrow().clone();
        let mut target = ConnectionID::default();
        if path.is_some() {
            if let Some(m) = self.visitor().migration() {
                target = m.alternative.borrow().connection_id.clone();
            }
        }
        if target.len() != saved.len() {
            if let Err(err) = self.creator.packet.flush_current_packet(self, now) {
                self.visitor().fail(err, false);
                return false;
            }
        }
        self.creator.set_server_connection_id(target);
        let written = self.write_path_probe_to_alternative(path, frame_type, data, now);
        self.creator.set_server_connection_id(saved);
        written
    }

    fn write_path_probe_to_alternative(
        &self,
        path: Option<&PathValidationContext>,
        frame_type: u64,
        data: &[u8],
        now: TimeTicks,
    ) -> bool {
        let Some(path) = path else {
            // PATH_CHALLENGE received on an old socket after migration.
            return true;
        };
        if path.writer.is_write_blocked() {
            // A write can reach the peer before its completion is posted.
            // Defer just this response until the socket returns the buffer.
            if frame_type == F_PATH_RESPONSE
                && path.wrote_challenge.get()
                && !path.writer.retry_timer.is_running()
                && path.pending_response.borrow().is_none()
            {
                *path.pending_response.borrow_mut() = Some(data.to_vec());
            }
            return true;
        }
        let capacity = self.max_packet_length();
        let packet = if frame_type == F_PATH_CHALLENGE {
            self.creator.serialize_path_challenge_connectivity_probing_packet(capacity, data)
        } else {
            self.creator.serialize_path_response_connectivity_probing_packet(capacity, &[data.to_vec()], true)
        };
        let Some(mut packet) = packet else {
            return false;
        };
        path.wrote_challenge.set(frame_type == F_PATH_CHALLENGE);
        path.writer.write_packet(std::mem::take(&mut packet.encrypted_buffer));
        self.sent.on_packet_sent(&mut packet, now, false, false);
        true
    }

    /// The host only promotes a validated alternate path to the same peer.
    /// The client ID is empty. Carry even an absent reset token to the new path.
    fn update_connection_ids_on_migration(&self, m: &ClientMigration) -> ConnectionID {
        let alt = m.alternative.borrow();
        if alt.connection_id.is_empty() {
            self.peer_reset_token.borrow_mut().clear();
        } else {
            *self.peer_reset_token.borrow_mut() = alt.stateless_reset_token.to_vec();
        }
        alt.connection_id.clone()
    }

    pub(super) fn migrate_path(
        &self,
        m: &ClientMigration,
        path: &PathValidationContext,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        let server_id = self.update_connection_ids_on_migration(m);
        let previous_length = self.creator.server_id.borrow().len();
        if previous_length != server_id.len() {
            self.creator.packet.flush_current_packet(self, now)?;
        }
        // Hand an already serialized datagram to the old writer before the
        // receive callback can close the connection on its new socket.
        let direct = {
            let mut c = self.coalesced_packet.borrow_mut();
            let direct = c.direct.take();
            if direct.is_some() {
                *c = CoalescedPacket { limit: c.limit, ..Default::default() };
            }
            direct
        };
        if let (Some(direct), Some(writer)) = (direct, self.writer()) {
            writer.write_packet(direct);
        }
        self.creator.set_server_connection_id(server_id);
        self.self_address.set(path.self_address.get());
        *self.writer.borrow_mut() = Some(path.writer.clone());
        self.maybe_clear_queued_packets_on_path_change();
        self.on_successful_migration(m, now);
        Ok(())
    }

    fn maybe_clear_queued_packets_on_path_change(&self) {
        if self.peer_issued_cid_manager.borrow().limit != 0 && self.has_queued_packets() {
            self.clear_queued_packets();
        }
    }

    fn on_successful_migration(&self, m: &ClientMigration, now: TimeTicks) {
        if self.is_path_degrading.get() {
            self.on_forward_progress_made(now);
        }
        *m.alternative.borrow_mut() = ConnectionIDData::default();
        // A local port change preserves the congestion controller and RTT.
    }
}

impl ClientMigration {
    pub(super) fn replace_retired_connection_id(&self, manager: &mut PeerIssuedConnectionIDManager) {
        let mut alternative = self.alternative.borrow_mut();
        if alternative.connection_id.is_empty() || manager.is_connection_id_active(&alternative.connection_id) {
            return;
        }
        *alternative = manager.consume_one_unused_connection_id().unwrap_or_default();
    }
}
