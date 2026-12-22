// Copyright (c) 2021 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/quic_client_session_cache.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::boringssl::ssl;

pub(super) const DEFAULT_MAX_ENTRIES: usize = 1024;

pub(super) fn is_valid(session: Option<&Rc<ssl::Session>>, now: u64) -> bool {
    let Some(session) = session else {
        return false;
    };
    // QUICHE and BoringSSL may sample the wall clock on different sides of a second.
    let created = session.time();
    !(now.wrapping_add(1) < created || now >= created.wrapping_add(session.timeout() as u64))
}

/// DoApplicationStatesMatch. An absent state differs from an empty one.
pub(super) fn do_application_states_match(state: Option<&[u8]>, other: Option<&[u8]>) -> bool {
    state == other
}

/// The key of the LRU key-value pair stays in the cache.
#[derive(Default)]
pub(super) struct CacheEntry {
    pub(super) sessions: [Option<Rc<ssl::Session>>; 2],
    pub(super) params: Option<Rc<dyn TransportParameters>>,
    pub(super) application_state: Option<Vec<u8>>,
    pub(super) token: Vec<u8>,
}

/// ClientSessionCache retains the two most recent tickets when both the
/// transport parameters and the application state match. The owning
/// session pool accesses the cache on its network sequence.
#[derive(Default)]
pub struct ClientSessionCache {
    pub(super) cache: QuicLRUCache,
}

impl ClientSessionCache {
    pub fn insert(
        &mut self,
        server_id: &ServerID,
        session: Rc<ssl::Session>,
        params: &dyn TransportParameters,
        application_state: Option<&[u8]>,
    ) {
        let Some(entry) = self.cache.lookup(&server_id.cache_key) else {
            self.create_and_insert_entry(server_id, session, params, application_state);
            return;
        };
        if entry.params.as_ref().is_some_and(|cached| params.equal(&**cached))
            && do_application_states_match(application_state, entry.application_state.as_deref())
        {
            entry.push_session(session);
            return;
        }
        self.cache.erase(&server_id.cache_key);
        self.create_and_insert_entry(server_id, session, params, application_state);
    }

    pub fn lookup(&mut self, server_id: &ServerID, now: u64) -> Option<ResumptionState> {
        let entry = self.cache.lookup(&server_id.cache_key)?;
        if !is_valid(entry.peek_session(), now) {
            self.cache.erase(&server_id.cache_key);
            return None;
        }
        Some(ResumptionState {
            tls_session: entry.pop_session(),
            transport_params: entry.params.as_ref().map(|params| params.clone_parameters()),
            application_state: entry.application_state.clone(),
            token: std::mem::take(&mut entry.token),
        })
    }

    pub fn clear_early_data(&mut self, server_id: &ServerID) {
        let Some(entry) = self.cache.lookup(&server_id.cache_key) else {
            return;
        };
        for session in entry.sessions.iter_mut().flatten() {
            *session = session.copy_without_early_data();
        }
    }

    pub fn on_new_token_received(&mut self, server_id: &ServerID, token: &[u8]) {
        if token.is_empty() {
            return;
        }
        let Some(entry) = self.cache.lookup(&server_id.cache_key) else {
            return;
        };
        entry.token = token.to_vec();
    }

    fn create_and_insert_entry(
        &mut self,
        server_id: &ServerID,
        session: Rc<ssl::Session>,
        params: &dyn TransportParameters,
        application_state: Option<&[u8]>,
    ) {
        let mut entry = CacheEntry {
            params: Some(params.clone_parameters()),
            application_state: application_state.map(<[u8]>::to_vec),
            ..Default::default()
        };
        entry.push_session(session);
        self.cache.insert(&server_id.cache_key, entry);
    }
}

impl CacheEntry {
    pub(super) fn push_session(&mut self, session: Rc<ssl::Session>) {
        if self.sessions[0].is_some() {
            self.sessions[1] = self.sessions[0].take();
        }
        self.sessions[0] = Some(session);
    }

    pub(super) fn pop_session(&mut self) -> Option<Rc<ssl::Session>> {
        let session = self.sessions[0].take()?;
        self.sessions[0] = self.sessions[1].take();
        Some(session)
    }

    pub(super) fn peek_session(&self) -> Option<&Rc<ssl::Session>> {
        self.sessions[0].as_ref()
    }
}
