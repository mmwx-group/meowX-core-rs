// Copyright 2020 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_path_validator.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::TimeTicks;

pub(super) const MAX_PATH_VALIDATION_RETRIES: usize = 2;

pub(super) struct PathValidator {
    pub(super) conn: Weak<QuicConnection>,
    pub(super) path: RefCell<Option<Rc<PathValidationContext>>>,
    pub(super) retry_timer: Rc<QuicChromeAlarm>,
    pub(super) retry_count: Cell<usize>,
    pub(super) probing_data: Cell<[[u8; 8]; 1 + MAX_PATH_VALIDATION_RETRIES]>,
}

impl PathValidator {
    /// The alarm invokes the session's onPathValidationRetry.
    pub(super) fn new(s: &Session) -> PathValidator {
        let weak = s.weak_self.clone();
        PathValidator {
            conn: Rc::downgrade(&s.connection),
            path: RefCell::default(),
            retry_timer: s.alarm_factory.borrow().create_alarm(Rc::new(move || {
                if let Some(s) = weak.upgrade() {
                    s.on_path_validation_retry();
                }
            })),
            retry_count: Cell::default(),
            probing_data: Cell::default(),
        }
    }

    pub(super) fn path(&self) -> Option<Rc<PathValidationContext>> {
        self.path.borrow().clone()
    }

    fn conn(&self) -> Rc<QuicConnection> {
        self.conn.upgrade().expect("the session owns the path validator")
    }

    pub(super) fn on_path_response(&self, data: &[u8], reader: Option<&Rc<ChromiumPacketReader>>) {
        let Some(path) = self.path() else {
            return;
        };
        if !same_object(reader, Some(&path.reader)) {
            return;
        }
        let probing_data = self.probing_data.get();
        if probing_data[..=self.retry_count.get()].iter().any(|probe| probe == data) {
            let conn = self.conn();
            let info = conn.last_received_packet_info.get();
            path.validated.set(true);
            path.response_packet.set(info.packet_number);
            // Dispatch the result before parsing the next frame. A write
            // still holding the challenge must complete or time out.
            if !path.challenge_write_pending() {
                conn.visitor().on_path_validation_success(&path, info.now);
            }
        }
    }

    pub(super) fn start_path_validation(&self, path: Rc<PathValidationContext>, now: TimeTicks) {
        self.cancel_path_validation();
        *self.path.borrow_mut() = Some(path);
        self.send_path_challenge_and_set_alarm(now);
    }

    pub(super) fn reset_path_validation(&self) {
        let path = self.path.borrow_mut().take();
        drop(path);
        self.retry_timer.cancel();
        self.retry_count.set(0);
    }

    pub(super) fn cancel_path_validation(&self) {
        let Some(path) = self.path() else {
            return;
        };
        self.conn().on_path_validation_failure_at_client(&path);
        self.reset_path_validation();
    }

    pub(super) fn on_retry_timeout(&self, now: TimeTicks) {
        self.retry_count.add(1);
        if self.retry_count.get() > MAX_PATH_VALIDATION_RETRIES {
            self.cancel_path_validation();
            return;
        }
        self.send_path_challenge_and_set_alarm(now);
    }

    fn send_path_challenge_and_set_alarm(&self, now: TimeTicks) {
        let Some(path) = self.path() else {
            return;
        };
        let conn = self.conn();
        let mut probing_data = self.probing_data.get();
        let payload = &mut probing_data[self.retry_count.get()];
        let random = conn.creator.random.rand_bytes(payload);
        let payload = *payload;
        self.probing_data.set(probing_data);
        if random.is_err() || !conn.send_path_challenge(&path, &payload, now) {
            self.cancel_path_validation();
            return;
        }
        // GetRetryTimeout uses three initial RTTs for a non-default writer.
        self.retry_timer.set(now + INITIAL_RTT * 3);
    }

    /// A failed probe write affects only the path being validated.
    pub(super) fn on_probe_write_complete(&self, result: DatagramWrite) {
        if self.path().is_some_and(|path| path.writer.on_write_complete(result).is_err()) {
            self.cancel_path_validation();
        }
    }
}
