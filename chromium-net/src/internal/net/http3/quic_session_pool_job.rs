// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_session_pool_job.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::quic::SessionAliasKey;
use crate::internal::quiche::quic::core::SessionDone;

pub(super) struct QuicJob {
    pool: Weak<SessionPool>,
    pub(super) key: SessionAliasKey,
    pub(super) crypto_config_handle: RefCell<Option<CryptoClientConfigHandle>>,
    /// A request leaves its job when it is dropped.
    pub(super) requests: RefCell<Vec<Weak<SessionRequest>>>,

    pub(super) done: SessionDone,
}

impl QuicJob {
    pub(super) fn new(
        pool: Weak<SessionPool>,
        key: SessionAliasKey,
        crypto_config_handle: CryptoClientConfigHandle,
    ) -> QuicJob {
        QuicJob {
            pool,
            key,
            crypto_config_handle: RefCell::new(Some(crypto_config_handle)),
            requests: RefCell::default(),
            done: SessionDone::default(),
        }
    }

    pub(super) fn pool(&self) -> Rc<SessionPool> {
        self.pool.upgrade().expect("QUIC session job outlived its pool")
    }

    pub(super) fn add_request(&self, request: &Rc<SessionRequest>) {
        request.added_to_job();
        self.requests.borrow_mut().push(Rc::downgrade(request));
        // A proxy tunnel only waits for the final session completion.
    }

    pub(super) fn has_request(&self, request: &SessionRequest) -> bool {
        self.requests.borrow().iter().any(|r| std::ptr::eq(r.as_ptr(), request))
    }

    pub(super) fn remove_request(&self, request: &SessionRequest) {
        request.removed_from_job();
        if !self.has_request(request) {
            panic!("unknown QUIC session request");
        }
        self.requests.borrow_mut().retain(|r| !std::ptr::eq(r.as_ptr(), request));
    }
}
