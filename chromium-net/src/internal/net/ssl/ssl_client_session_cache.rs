// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/ssl/ssl_client_session_cache.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use crate::internal::base::{time_now, LRUCache};
use crate::internal::boringssl::ssl::Session;
use crate::internal::net::base::{HostPortPair, NetworkAnonymizationKey};

pub(super) const MAX_ENTRIES: usize = 1024;
pub(super) const EXPIRATION_CHECK_COUNT: usize = 256;

/// SSLClientSessionCache::Key. Privacy mode, proxy chain, chain index
/// and session usage are constant within a single outbound.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct SessionKey {
    pub(super) server: HostPortPair,
    pub(super) dest_ip: String,
    pub(super) network_anonymization_key: NetworkAnonymizationKey,
}

#[derive(Default)]
pub(super) struct SessionEntry {
    sessions: [Option<Rc<Session>>; 2],
}

impl SessionEntry {
    fn push(&mut self, s: Rc<Session>) {
        if self.sessions[0].as_ref().is_some_and(|s| s.should_be_single_use()) {
            self.sessions[1] = self.sessions[0].take();
        }
        self.sessions[0] = Some(s);
    }

    fn pop(&mut self) -> Option<Rc<Session>> {
        let s = self.sessions[0].clone()?;
        if s.should_be_single_use() {
            self.sessions[0] = self.sessions[1].take();
        }
        Some(s)
    }

    fn expire_sessions(&mut self, now: i64) -> bool {
        if is_expired(self.sessions[0].as_deref(), now) {
            return true;
        }
        if self.sessions[1].is_some() && is_expired(self.sessions[1].as_deref(), now) {
            self.sessions[1] = None;
        }
        false
    }
}

fn is_expired(s: Option<&Session>, now: i64) -> bool {
    let Some(s) = s else {
        return true;
    };
    if now < 0 {
        return true;
    }
    let now_u64 = now as u64;
    let created = s.time();
    now_u64 < created.wrapping_sub(1) || now_u64 >= created.wrapping_add(s.timeout() as u64)
}

/// All sockets sharing this cache run on the same network sequence.
pub(super) struct ClientSessionCache {
    pub(super) generation_number: u64,
    pub(super) cache: LRUCache<SessionKey, SessionEntry>,
    pub(super) lookups_since_flush: usize,
}

impl ClientSessionCache {
    pub(super) fn new() -> ClientSessionCache {
        ClientSessionCache { generation_number: 0, cache: LRUCache::new(MAX_ENTRIES), lookups_since_flush: 0 }
    }

    pub(super) fn lookup(&mut self, key: &SessionKey) -> Option<Rc<Session>> {
        self.lookups_since_flush += 1;
        if self.lookups_since_flush >= EXPIRATION_CHECK_COUNT {
            self.lookups_since_flush = 0;
            self.flush_expired_sessions();
        }
        let iter = self.cache.get(key)?;
        let now = time_now().unix();
        let value = self.cache.value_mut(iter);
        let s = value.pop();
        if value.expire_sessions(now) {
            self.cache.erase(iter);
        }
        if is_expired(s.as_deref(), now) {
            return None;
        }
        s
    }

    pub(super) fn insert(&mut self, generation_number: u64, key: SessionKey, s: Rc<Session>) {
        if generation_number != self.generation_number {
            return;
        }
        let iter = self.cache.get(&key).or_else(|| self.cache.put(key, SessionEntry::default()));
        let Some(iter) = iter else {
            return;
        };
        self.cache.value_mut(iter).push(s);
    }

    pub(super) fn flush(&mut self) {
        self.generation_number += 1;
        self.cache.clear();
    }

    pub(super) fn flush_expired_sessions(&mut self) {
        let now = time_now().unix();
        let mut iter = self.cache.begin();
        while let Some(entry) = iter {
            if self.cache.value_mut(entry).expire_sessions(now) {
                iter = self.cache.erase(entry);
            } else {
                iter = self.cache.next(entry);
            }
        }
    }
}
