// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection_id_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::{RepeatingClosure, TimeTicks};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ConnectionIDData {
    pub(super) connection_id: ConnectionID,
    pub(super) sequence_number: u64,
    pub(super) stateless_reset_token: [u8; STATELESS_RESET_TOKEN_LENGTH],
}

fn find_connection_id_data(ids: &[ConnectionIDData], cid: &ConnectionID) -> Option<usize> {
    ids.iter().position(|data| data.connection_id == *cid)
}

#[derive(Default)]
pub(super) struct PeerIssuedConnectionIDManager {
    pub(super) limit: u64,
    pub(super) retire_connection_id_alarm: Rc<QuicChromeAlarm>,
    pub(super) active: Vec<ConnectionIDData>,
    pub(super) unused: Vec<ConnectionIDData>,
    pub(super) retiring: Vec<ConnectionIDData>,
    pub(super) recent: IntervalSet,
    pub(super) retire_prior: u64,
}

impl PeerIssuedConnectionIDManager {
    pub(super) fn initialize(
        &mut self,
        server: ConnectionID,
        limit: u64,
        factory: &QuicChromiumAlarmFactory,
        on_alarm: RepeatingClosure,
    ) {
        self.retire_connection_id_alarm = factory.create_alarm(on_alarm);
        self.limit = limit;
        self.active.push(ConnectionIDData { connection_id: server, ..Default::default() });
        self.recent.add(0, 1);
    }

    pub(super) fn is_connection_id_new(&self, cid: &ConnectionID) -> bool {
        if find_connection_id_data(&self.active, cid).is_some() {
            return false;
        }
        if find_connection_id_data(&self.unused, cid).is_some() {
            return false;
        }
        if find_connection_id_data(&self.retiring, cid).is_some() {
            return false;
        }
        true
    }

    fn schedule_retirement(&self) {
        if !self.retire_connection_id_alarm.is_set() {
            self.retire_connection_id_alarm.set(TimeTicks::now());
        }
    }

    fn prepare_to_retire_connection_id_prior_to(
        &mut self,
        retire_prior_to: u64,
        ids: Vec<ConnectionIDData>,
    ) -> Vec<ConnectionIDData> {
        let mut keep = Vec::with_capacity(ids.len());
        for data in ids {
            if data.sequence_number >= retire_prior_to {
                keep.push(data);
            } else {
                self.retiring.push(data);
                self.schedule_retirement();
            }
        }
        keep
    }

    /// Returns whether the frame is a duplicate.
    pub(super) fn on_new_connection_id_frame(&mut self, f: NewConnectionIDFrame) -> Result<bool, ConnectionError> {
        if self.recent.contains(f.sequence_number) {
            return Ok(true);
        }
        if !self.is_connection_id_new(&f.connection_id) {
            return Err(new_connection_close_frame(
                Q_PROTOCOL_VIOLATION,
                0,
                "Received a NEW_CONNECTION_ID frame that reuses a previously seen Id.",
                F_NEW_CONNECTION_ID,
            ));
        }
        self.recent.add_optimized_for_append(f.sequence_number, f.sequence_number + 1);
        if self.recent.len() > MAX_CONNECTION_ID_SEQUENCE_INTERVALS {
            return Err(new_connection_close_frame(
                Q_PROTOCOL_VIOLATION,
                0,
                "Too many disjoint connection Id sequence number intervals.",
                F_NEW_CONNECTION_ID,
            ));
        }

        let data = ConnectionIDData {
            connection_id: f.connection_id,
            sequence_number: f.sequence_number,
            stateless_reset_token: f.stateless_reset_token,
        };
        if f.sequence_number < self.retire_prior {
            self.retiring.push(data);
            self.schedule_retirement();
            return Ok(false);
        }
        if f.retire_prior_to > self.retire_prior {
            self.retire_prior = f.retire_prior_to;
            let active = std::mem::take(&mut self.active);
            self.active = self.prepare_to_retire_connection_id_prior_to(f.retire_prior_to, active);
            let unused = std::mem::take(&mut self.unused);
            self.unused = self.prepare_to_retire_connection_id_prior_to(f.retire_prior_to, unused);
        }

        if (self.active.len() + self.unused.len()) as u64 >= self.limit {
            return Err(new_connection_close_frame(
                Q_CONNECTION_ID_LIMIT_ERROR,
                0,
                "Peer provides more connection IDs than the limit.",
                F_NEW_CONNECTION_ID,
            ));
        }
        self.unused.push(data);
        Ok(false)
    }

    pub(super) fn consume_one_unused_connection_id(&mut self) -> Option<ConnectionIDData> {
        let data = self.unused.pop()?;
        self.active.push(data.clone());
        Some(data)
    }

    fn prepare_to_retire_active_connection_id(&mut self, cid: &ConnectionID) {
        if let Some(i) = find_connection_id_data(&self.active, cid) {
            let data = self.active.remove(i);
            self.retiring.push(data);
            self.schedule_retirement();
        }
    }

    pub(super) fn maybe_retire_unused_connection_ids(&mut self, on_path: &[ConnectionID]) {
        let cids_to_retire: Vec<ConnectionID> = self
            .active
            .iter()
            .filter(|data| !on_path.contains(&data.connection_id))
            .map(|data| data.connection_id.clone())
            .collect();
        for cid in &cids_to_retire {
            self.prepare_to_retire_active_connection_id(cid);
        }
    }

    pub(super) fn is_connection_id_active(&self, cid: &ConnectionID) -> bool {
        find_connection_id_data(&self.active, cid).is_some()
    }

    pub(super) fn consume_to_be_retired_connection_id_sequence_numbers(&mut self) -> Vec<u64> {
        self.retiring.drain(..).map(|data| data.sequence_number).collect()
    }

    pub(super) fn replace_connection_id(&mut self, old_id: &ConnectionID, new_id: ConnectionID) {
        if let Some(i) = find_connection_id_data(&self.active, old_id) {
            self.active[i].connection_id = new_id;
            return;
        }
        if let Some(i) = find_connection_id_data(&self.retiring, old_id) {
            self.retiring[i].connection_id = new_id;
        }
    }
}
