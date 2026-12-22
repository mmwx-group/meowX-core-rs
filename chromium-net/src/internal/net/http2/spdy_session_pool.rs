// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_session_pool.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::base::{ERR_ABORTED, ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY, OK};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::{spdy, ssl};
use crate::internal::quiche::http2::decoder::SettingsParameter;
use crate::internal::quiche::http2::SettingsMap;

/// SessionPool and its sessions run on the same network sequence.
/// A session can be unavailable for new streams while existing ones drain.
///
/// The pool owns its sessions until their transport is closed. A session
/// refers back to the pool weakly.
pub struct SessionPool {
    runner: Rc<SingleThreadTaskRunner>,
    http_server_properties: Rc<ServerProperties>,
    pub(super) sessions: RefCell<Vec<Rc<Session>>>,
    pub(super) available_sessions: RefCell<HashMap<SessionKey, Rc<Session>>>,
    /// Read-only after construction.
    pub(super) initial_settings: SettingsMap,
    weak_self: Weak<SessionPool>,
}

impl SessionPool {
    pub fn new(
        runner: &Rc<SingleThreadTaskRunner>,
        properties: &Rc<ServerProperties>,
    ) -> Rc<SessionPool> {
        let settings = SettingsMap::from_iter([(
            SettingsParameter::INITIAL_WINDOW_SIZE,
            STREAM_MAX_RECV_WINDOW_SIZE as u32,
        )]);
        Rc::new_cyclic(|weak| SessionPool {
            runner: runner.clone(),
            http_server_properties: properties.clone(),
            sessions: RefCell::new(Vec::new()),
            available_sessions: RefCell::new(HashMap::new()),
            initial_settings: add_default_http2_settings(settings),
            weak_self: weak.clone(),
        })
    }

    /// Starts a session on a negotiated h2 connection and makes it available
    /// under `key`, which must not have an available session already.
    pub fn create_available_session_from_socket(
        &self,
        key: &SessionKey,
        conn: Rc<dyn ssl::ClientSocket>,
    ) -> Result<Rc<dyn spdy::Session>, i32> {
        let session = self.create_session(key);
        session.initialize_with_socket(conn, &self.weak_self);
        self.insert_session(key, session)
    }

    pub fn find_available_session(&self, key: &SessionKey) -> Option<Rc<dyn spdy::Session>> {
        let session = self.lookup_available_session_by_key(key)?;
        if *key == session.spdy_session_key {
            return Some(session);
        }
        None
    }

    pub(super) fn make_session_unavailable(&self, session: &Session) {
        self.unmap_key(&session.spdy_session_key, session);
    }

    pub(super) fn remove_unavailable_session(&self, session: &Session) {
        let removed = {
            let mut sessions = self.sessions.borrow_mut();
            let i = sessions
                .iter()
                .position(|s| std::ptr::eq(Rc::as_ptr(s), session));
            i.map(|i| sessions.remove(i))
        };
        // Possibly the last reference: drop it outside the borrow.
        drop(removed);
    }

    pub fn close_current_idle_sessions(&self) {
        self.close_current_sessions_helper(ERR_ABORTED, "Closing idle sessions.", true);
    }

    /// The owner stops new jobs before shutdown. A single snapshot therefore
    /// covers all sessions. TaskRunner.Close joins their host cleanup.
    pub fn close_all_sessions(&self) {
        let current_sessions =
            self.close_current_sessions_helper(ERR_ABORTED, "Closing all sessions.", false);
        for session in current_sessions {
            session.close_transport();
        }
    }

    pub(super) fn map_key_to_available_session(&self, key: &SessionKey, session: &Rc<Session>) {
        let mut available_sessions = self.available_sessions.borrow_mut();
        if available_sessions.contains_key(key) {
            panic!("duplicate SPDY session");
        }
        available_sessions.insert(key.clone(), session.clone());
    }

    pub(super) fn lookup_available_session_by_key(&self, key: &SessionKey) -> Option<Rc<Session>> {
        self.available_sessions.borrow().get(key).cloned()
    }

    pub(super) fn unmap_key(&self, key: &SessionKey, expected: &Session) {
        let session = self.lookup_available_session_by_key(key);
        // A late release must not remove a replacement with the same key.
        if !session.is_some_and(|session| std::ptr::eq(Rc::as_ptr(&session), expected)) {
            return;
        }
        let removed = self.available_sessions.borrow_mut().remove(key);
        drop(removed);
    }

    fn close_current_sessions_helper(
        &self,
        err: i32,
        description: &str,
        idle_only: bool,
    ) -> Vec<Rc<Session>> {
        let current_sessions = self.sessions.borrow().clone();
        for session in &current_sessions {
            if idle_only && session.is_active() {
                continue;
            }
            if session.availability_state.get() == AvailabilityState::Draining {
                continue;
            }
            session.close_session_on_error(err, description);
        }
        current_sessions
    }

    pub(super) fn create_session(&self, key: &SessionKey) -> Rc<Session> {
        Session::new(
            key.clone(),
            self.http_server_properties.clone(),
            self.initial_settings.clone(),
            self.runner.clone(),
        )
    }

    pub(super) fn insert_session(
        &self,
        key: &SessionKey,
        session: Rc<Session>,
    ) -> Result<Rc<dyn spdy::Session>, i32> {
        self.sessions.borrow_mut().push(session.clone());
        self.map_key_to_available_session(key, &session);

        // kSpdySessionForProxyAdditionalChecks is enabled.
        if !session.has_acceptable_transport_security() {
            session.close_session_on_error(ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY, "");
            return Err(ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY);
        }
        let rv = session.parse_alps();
        if rv != OK {
            return Err(rv);
        }
        Ok(session)
    }
}
