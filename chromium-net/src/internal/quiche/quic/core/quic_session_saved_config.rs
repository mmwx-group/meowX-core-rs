// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of QuicSession::SavedConfig in quiche/quic/core/quic_session.{h,cc}
// in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Ref, RefMut};

use super::*;

/// The IETF proxy creates streams after discarding the handshake keys.
/// Only the three directional windows are queried after DeleteConfig.
#[derive(Default)]
pub(super) struct SavedConfig {
    pub(super) config: Option<QuicConfig>,
    pub(super) initial_max_stream_data_bytes_unidirectional: FixedUint62,
    pub(super) initial_max_stream_data_bytes_outgoing_bidirectional: FixedUint62,
    pub(super) initial_max_stream_data_bytes_incoming_bidirectional: FixedUint62,
}

impl Session {
    /// The negotiated configuration, until DeleteConfig.
    pub(super) fn config(&self) -> Ref<'_, QuicConfig> {
        Ref::map(self.saved_config.borrow(), |saved| saved.config.as_ref().expect("QuicConfig was deleted"))
    }

    pub(super) fn config_mut(&self) -> RefMut<'_, QuicConfig> {
        RefMut::map(self.saved_config.borrow_mut(), |saved| saved.config.as_mut().expect("QuicConfig was deleted"))
    }
}

impl SavedConfig {
    pub(super) fn new(config: QuicConfig) -> SavedConfig {
        SavedConfig { config: Some(config), ..Default::default() }
    }

    pub(super) fn delete_config(&mut self) {
        let Some(c) = self.config.take() else {
            return;
        };
        if c.initial_max_stream_data_bytes_unidirectional.has_receive_value {
            self.initial_max_stream_data_bytes_unidirectional.set_received_value(c.initial_max_stream_data_bytes_unidirectional.receive_value);
        }
        if c.initial_max_stream_data_bytes_outgoing_bidirectional.has_receive_value {
            self.initial_max_stream_data_bytes_outgoing_bidirectional.set_received_value(c.initial_max_stream_data_bytes_outgoing_bidirectional.receive_value);
        }
        if c.initial_max_stream_data_bytes_incoming_bidirectional.has_receive_value {
            self.initial_max_stream_data_bytes_incoming_bidirectional.set_received_value(c.initial_max_stream_data_bytes_incoming_bidirectional.receive_value);
        }

        self.initial_max_stream_data_bytes_unidirectional.set_send_value(c.get_initial_max_stream_data_bytes_unidirectional_to_send());
        self.initial_max_stream_data_bytes_outgoing_bidirectional.set_send_value(c.get_initial_max_stream_data_bytes_outgoing_bidirectional_to_send());
        self.initial_max_stream_data_bytes_incoming_bidirectional.set_send_value(c.get_initial_max_stream_data_bytes_incoming_bidirectional_to_send());
    }

    pub(super) fn has_received_initial_max_stream_data_bytes_unidirectional(&self) -> bool {
        match &self.config {
            None => self.initial_max_stream_data_bytes_unidirectional.has_receive_value,
            Some(config) => config.initial_max_stream_data_bytes_unidirectional.has_receive_value,
        }
    }

    pub(super) fn has_received_initial_max_stream_data_bytes_outgoing_bidirectional(&self) -> bool {
        match &self.config {
            None => self.initial_max_stream_data_bytes_outgoing_bidirectional.has_receive_value,
            Some(config) => config.initial_max_stream_data_bytes_outgoing_bidirectional.has_receive_value,
        }
    }

    pub(super) fn has_received_initial_max_stream_data_bytes_incoming_bidirectional(&self) -> bool {
        match &self.config {
            None => self.initial_max_stream_data_bytes_incoming_bidirectional.has_receive_value,
            Some(config) => config.initial_max_stream_data_bytes_incoming_bidirectional.has_receive_value,
        }
    }

    pub(super) fn received_initial_max_stream_data_bytes_unidirectional(&self) -> u64 {
        match &self.config {
            None => self.initial_max_stream_data_bytes_unidirectional.receive_value,
            Some(config) => config.initial_max_stream_data_bytes_unidirectional.receive_value,
        }
    }

    pub(super) fn received_initial_max_stream_data_bytes_outgoing_bidirectional(&self) -> u64 {
        match &self.config {
            None => self.initial_max_stream_data_bytes_outgoing_bidirectional.receive_value,
            Some(config) => config.initial_max_stream_data_bytes_outgoing_bidirectional.receive_value,
        }
    }

    pub(super) fn received_initial_max_stream_data_bytes_incoming_bidirectional(&self) -> u64 {
        match &self.config {
            None => self.initial_max_stream_data_bytes_incoming_bidirectional.receive_value,
            Some(config) => config.initial_max_stream_data_bytes_incoming_bidirectional.receive_value,
        }
    }

    pub(super) fn get_initial_max_stream_data_bytes_unidirectional_to_send(&self) -> u64 {
        match &self.config {
            None => self.initial_max_stream_data_bytes_unidirectional.send_value,
            Some(config) => config.get_initial_max_stream_data_bytes_unidirectional_to_send(),
        }
    }

    pub(super) fn get_initial_max_stream_data_bytes_outgoing_bidirectional_to_send(&self) -> u64 {
        match &self.config {
            None => self.initial_max_stream_data_bytes_outgoing_bidirectional.send_value,
            Some(config) => config.get_initial_max_stream_data_bytes_outgoing_bidirectional_to_send(),
        }
    }

    pub(super) fn get_initial_max_stream_data_bytes_incoming_bidirectional_to_send(&self) -> u64 {
        match &self.config {
            None => self.initial_max_stream_data_bytes_incoming_bidirectional.send_value,
            Some(config) => config.get_initial_max_stream_data_bytes_incoming_bidirectional_to_send(),
        }
    }
}
