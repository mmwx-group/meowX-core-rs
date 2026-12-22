// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_cache.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use super::*;
use crate::internal::base as chromium;
use crate::internal::net::base;
use crate::internal::url;

// Helper to find the containing directory of path. In RFC 2617 this is what
// they call the "last symbolic element in the absolute path".
// Examples:
//   "/foo/bar.txt" --> "/foo/"
//   "/foo/" --> "/foo/"
pub(super) fn get_parent_directory(path: &str) -> &str {
    let Some(last_slash) = path.rfind('/') else {
        // No slash (absolute paths always start with slash, so this must be
        // the proxy case which uses empty string).
        return path;
    };
    &path[..last_slash + 1]
}

// Return true if |path| is a subpath of |container|. In other words, is
// |container| an ancestor of |path|?
pub(super) fn is_enclosing_path(container: &str, path: &str) -> bool {
    container.is_empty() && path.is_empty() || !container.is_empty() && path.starts_with(container)
}

/// Go hands out `*authEntry` and the caller updates the entry through it.
/// Here the entry is shared by `Rc`, and the fields that change after the
/// insertion are cells. Its identity is that of the `Rc`.
#[derive(Debug, Default)]
pub struct AuthEntry {
    pub(super) scheme_host_port: url::SchemeHostPort,
    pub(super) realm: String,
    pub(super) scheme: AuthScheme,
    pub(super) auth_challenge: RefCell<Vec<u8>>,
    pub(super) credentials: RefCell<base::AuthCredentials>,
    pub(super) nonce_count: Cell<i32>,
    pub(super) paths: RefCell<VecDeque<String>>,
    pub(super) creation_time_ticks: chromium::TimeTicks,
    pub(super) last_use_time_ticks: Cell<chromium::TimeTicks>,
    pub(super) creation_time: chromium::Time,
}

impl AuthEntry {
    pub(super) fn increment_nonce_count(&self) -> i32 {
        self.nonce_count.set(self.nonce_count.get().wrapping_add(1));
        self.nonce_count.get()
    }

    pub(super) fn update_stale_challenge(&self, auth_challenge: &[u8]) {
        *self.auth_challenge.borrow_mut() = auth_challenge.to_vec();
        self.nonce_count.set(1);
    }

    pub(super) fn add_path(&self, path: &str) {
        let parent_dir = get_parent_directory(path);
        if !self.has_enclosing_path(parent_dir, None) {
            let mut paths = self.paths.borrow_mut();
            // Remove any entries that have been subsumed by the new entry.
            paths.retain(|x| !is_enclosing_path(parent_dir, x));
            // Failsafe to prevent unbounded memory growth of the cache.
            if paths.len() >= MAX_NUM_PATHS_PER_REALM_ENTRY {
                paths.pop_back();
            }
            // Add new path.
            paths.push_front(parent_dir.to_string());
        }
    }

    pub(super) fn has_enclosing_path(&self, dir: &str, path_len: Option<&mut usize>) -> bool {
        let mut paths = self.paths.borrow_mut();
        for it in 0..paths.len() {
            if is_enclosing_path(&paths[it], dir) {
                // No element of paths_ may enclose any other element.
                // Therefore this path is the tightest bound.  Important because
                // the length returned is used to determine the cache entry that
                // has the closest enclosing path in LookupByPath().
                if let Some(path_len) = path_len {
                    *path_len = paths[it].len();
                }
                // Move the found path up by one place so that more frequently used paths
                // migrate towards the beginning of the list of paths.
                if it != 0 {
                    paths.swap(it, it - 1);
                }
                return true;
            }
        }
        false
    }
}

pub(super) const MAX_NUM_PATHS_PER_REALM_ENTRY: usize = 10;
pub(super) const MAX_NUM_REALM_ENTRIES: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EntryMapKey {
    pub(super) scheme_host_port: url::SchemeHostPort,
    pub(super) target: AuthTarget,
    pub(super) network_anonymization_key: base::NetworkAnonymizationKey,
}

impl EntryMapKey {
    pub(super) fn new(
        scheme_host_port: &url::SchemeHostPort,
        target: AuthTarget,
        network_anonymization_key: &base::NetworkAnonymizationKey,
        key_server_entries_by_network_anonymization_key: bool,
    ) -> EntryMapKey {
        let mut key = EntryMapKey {
            scheme_host_port: scheme_host_port.clone(),
            target,
            network_anonymization_key: base::NetworkAnonymizationKey::default(),
        };
        if target == AuthTarget::AuthServer && key_server_entries_by_network_anonymization_key {
            key.network_anonymization_key = network_anonymization_key.clone();
        }
        key
    }

    pub(super) fn less(&self, other: &EntryMapKey) -> bool {
        if self.scheme_host_port != other.scheme_host_port {
            return self.scheme_host_port.less(&other.scheme_host_port);
        }
        if self.target != other.target {
            return self.target < other.target;
        }
        if self.network_anonymization_key == other.network_anonymization_key {
            return false;
        }
        // Only distinct server partitions reach this comparison. The token
        // orders ties, never authorizes a cache hit. A missing token sorts
        // as zero and equal_range still compares the complete keys.
        let left = self.network_anonymization_key.token().unwrap_or_default();
        let right = other.network_anonymization_key.token().unwrap_or_default();
        left.less(right)
    }
}

#[derive(Clone, Debug)]
pub(super) struct AuthCacheRecord {
    pub(super) key: EntryMapKey,
    pub(super) entry: Rc<AuthEntry>,
}

/// A sorted vector implements EntryMap's bounded multimap. Equal keys stay
/// together in insertion order, which breaks ties between equal path lengths.
#[derive(Debug, Default)]
pub(super) struct EntryMap(pub(super) Vec<AuthCacheRecord>);

/// The network sequence owns all entries, including nonce increments.
///
/// The session and all its controllers share one cache, as `Rc<AuthCache>`.
/// The clocks are plain fields: a test replaces them before it shares the
/// cache.
pub struct AuthCache {
    pub(super) tick_clock: Box<dyn Fn() -> chromium::TimeTicks>,
    pub(super) clock: Box<dyn Fn() -> chromium::Time>,
    pub(super) key_server_entries_by_network_anonymization_key: bool,
    pub(super) entries: RefCell<EntryMap>,
}

impl AuthCache {
    pub fn new(key_server_entries_by_network_anonymization_key: bool) -> AuthCache {
        AuthCache {
            tick_clock: Box::new(chromium::time_ticks_now),
            clock: Box::new(chromium::time_now),
            key_server_entries_by_network_anonymization_key,
            entries: RefCell::new(EntryMap::default()),
        }
    }

    fn entry_map_key(
        &self,
        scheme_host_port: &url::SchemeHostPort,
        target: AuthTarget,
        network_anonymization_key: &base::NetworkAnonymizationKey,
    ) -> EntryMapKey {
        EntryMapKey::new(
            scheme_host_port,
            target,
            network_anonymization_key,
            self.key_server_entries_by_network_anonymization_key,
        )
    }

    pub(super) fn lookup(
        &self,
        scheme_host_port: &url::SchemeHostPort,
        target: AuthTarget,
        realm: &str,
        scheme: AuthScheme,
        network_anonymization_key: &base::NetworkAnonymizationKey,
    ) -> Option<Rc<AuthEntry>> {
        let i = self.lookup_entry_it(
            scheme_host_port,
            target,
            realm,
            scheme,
            network_anonymization_key,
        )?;
        Some(self.entries.borrow().0[i].entry.clone())
    }

    pub(super) fn lookup_by_path(
        &self,
        scheme_host_port: &url::SchemeHostPort,
        target: AuthTarget,
        network_anonymization_key: &base::NetworkAnonymizationKey,
        path: &str,
    ) -> Option<Rc<AuthEntry>> {
        // RFC 2617 section 2:
        // A client SHOULD assume that all paths at or deeper than the depth of
        // the last symbolic element in the path field of the Request-URI also are
        // within the protection space ...
        let parent_dir = get_parent_directory(path);
        let key = self.entry_map_key(scheme_host_port, target, network_anonymization_key);
        let mut best_match: Option<Rc<AuthEntry>> = None;
        let mut best_match_length = 0;
        {
            // Linear scan through the <scheme, realm> entries for the given
            // SchemeHostPort.
            let entries = self.entries.borrow();
            let (first, last) = entries.equal_range(&key);
            for i in first..last {
                let mut length = 0;
                let entry = &entries.0[i].entry;
                if entry.has_enclosing_path(parent_dir, Some(&mut length))
                    && (best_match.is_none() || length > best_match_length)
                {
                    best_match = Some(entry.clone());
                    best_match_length = length;
                }
            }
        }
        if let Some(best_match_entry) = &best_match {
            best_match_entry
                .last_use_time_ticks
                .set((self.tick_clock)());
        }
        best_match
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &self,
        scheme_host_port: &url::SchemeHostPort,
        target: AuthTarget,
        realm: &str,
        scheme: AuthScheme,
        network_anonymization_key: &base::NetworkAnonymizationKey,
        auth_challenge: &[u8],
        credentials: &base::AuthCredentials,
        path: &str,
    ) -> Rc<AuthEntry> {
        let now_ticks = (self.tick_clock)();
        // Check for existing entry (we will re-use it if present).
        let entry = match self.lookup(
            scheme_host_port,
            target,
            realm,
            scheme,
            network_anonymization_key,
        ) {
            Some(entry) => entry,
            None => {
                // Failsafe to prevent unbounded memory growth of the cache.
                let num_entries = self.entries.borrow().0.len();
                if num_entries >= MAX_NUM_REALM_ENTRIES {
                    self.evict_least_recently_used_entry();
                }
                let entry = Rc::new(AuthEntry {
                    scheme_host_port: scheme_host_port.clone(),
                    realm: realm.to_string(),
                    scheme,
                    creation_time_ticks: now_ticks,
                    creation_time: (self.clock)(),
                    ..Default::default()
                });
                let key = self.entry_map_key(scheme_host_port, target, network_anonymization_key);
                self.entries.borrow_mut().insert(key, entry.clone());
                entry
            }
        };
        *entry.auth_challenge.borrow_mut() = auth_challenge.to_vec();
        *entry.credentials.borrow_mut() = credentials.clone();
        entry.nonce_count.set(1);
        entry.add_path(path);
        entry.last_use_time_ticks.set(now_ticks);
        entry
    }

    pub(super) fn remove(
        &self,
        scheme_host_port: &url::SchemeHostPort,
        target: AuthTarget,
        realm: &str,
        scheme: AuthScheme,
        network_anonymization_key: &base::NetworkAnonymizationKey,
        credentials: &base::AuthCredentials,
    ) -> bool {
        let Some(i) = self.lookup_entry_it(
            scheme_host_port,
            target,
            realm,
            scheme,
            network_anonymization_key,
        ) else {
            return false;
        };
        let entry = self.entries.borrow().0[i].entry.clone();
        if credentials.equals(&entry.credentials.borrow()) {
            self.entries.borrow_mut().erase(i);
            return true;
        }
        false
    }

    pub(super) fn update_stale_challenge(
        &self,
        scheme_host_port: &url::SchemeHostPort,
        target: AuthTarget,
        realm: &str,
        scheme: AuthScheme,
        network_anonymization_key: &base::NetworkAnonymizationKey,
        auth_challenge: &[u8],
    ) -> bool {
        let Some(entry) = self.lookup(
            scheme_host_port,
            target,
            realm,
            scheme,
            network_anonymization_key,
        ) else {
            return false;
        };
        entry.update_stale_challenge(auth_challenge);
        entry.last_use_time_ticks.set((self.tick_clock)());
        true
    }

    /// `None` is the end iterator.
    pub(super) fn lookup_entry_it(
        &self,
        scheme_host_port: &url::SchemeHostPort,
        target: AuthTarget,
        realm: &str,
        scheme: AuthScheme,
        network_anonymization_key: &base::NetworkAnonymizationKey,
    ) -> Option<usize> {
        // Linear scan through the <scheme, realm> entries for the given
        // SchemeHostPort and NetworkAnonymizationKey.
        let key = self.entry_map_key(scheme_host_port, target, network_anonymization_key);
        let entries = self.entries.borrow();
        let (first, last) = entries.equal_range(&key);
        for i in first..last {
            let entry = &entries.0[i].entry;
            if entry.scheme == scheme && entry.realm == realm {
                entry.last_use_time_ticks.set((self.tick_clock)());
                return Some(i);
            }
        }
        None
    }

    /// Linear scan through all entries to find least recently used entry (by
    /// oldest `last_use_time_ticks` and evict it.
    pub(super) fn evict_least_recently_used_entry(&self) {
        let now_ticks = (self.tick_clock)();
        let mut entries = self.entries.borrow_mut();
        let mut oldest = entries.0.len();
        let mut oldest_last_use_time_ticks = now_ticks;
        for (i, it) in entries.0.iter().enumerate() {
            if it.entry.last_use_time_ticks.get() < oldest_last_use_time_ticks
                || oldest == entries.0.len()
            {
                oldest = i;
                oldest_last_use_time_ticks = it.entry.last_use_time_ticks.get();
            }
        }
        entries.erase(oldest);
    }
}

// The equivalent of std::multimap operations for at most 20 entries.
// Compare complete keys for equality so distinct server partitions remain
// separate even when they have the same origin and target.
impl EntryMap {
    pub(super) fn equal_range(&self, key: &EntryMapKey) -> (usize, usize) {
        let m = &self.0;
        let mut first = m.partition_point(|record| record.key.less(key));
        while first < m.len() && m[first].key != *key && !key.less(&m[first].key) {
            first += 1;
        }
        let mut last = first;
        while last < m.len() && m[last].key == *key {
            last += 1;
        }
        (first, last)
    }

    /// Go returns a new empty entry for the caller to fill. The key fields of
    /// an entry never change, so the caller passes the finished entry here.
    pub(super) fn insert(&mut self, key: EntryMapKey, entry: Rc<AuthEntry>) {
        let (_, pos) = self.equal_range(&key);
        self.0.insert(pos, AuthCacheRecord { key, entry });
    }

    pub(super) fn erase(&mut self, pos: usize) {
        self.0.remove(pos);
    }
}
