// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_alarm.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

impl QuicChromeAlarm {
    pub(super) fn set(self: &Rc<Self>, new_deadline: TimeTicks) {
        if self.is_permanently_cancelled() {
            return;
        }
        self.deadline.set(new_deadline);
        self.set_impl();
    }

    pub(super) fn permanent_cancel(&self) {
        self.cancel_internal(true)
    }
    pub(super) fn cancel(&self) {
        self.cancel_internal(false)
    }

    pub(super) fn cancel_internal(&self, permanent: bool) {
        if self.is_set() {
            self.deadline.set(TimeTicks::default());
            self.cancel_impl();
        }
        if permanent {
            let delegate = self.delegate.borrow_mut().take();
            drop(delegate);
        }
    }

    pub(super) fn is_permanently_cancelled(&self) -> bool {
        self.delegate.borrow().is_none()
    }

    pub(super) fn update(self: &Rc<Self>, new_deadline: TimeTicks, granularity: TimeDelta) {
        if self.is_permanently_cancelled() {
            return;
        }
        if new_deadline.is_null() {
            self.cancel();
            return;
        }
        if (new_deadline - self.deadline.get()).in_microseconds().abs() < granularity.in_microseconds() {
            return;
        }
        let was_set = self.is_set();
        self.deadline.set(new_deadline);
        if was_set {
            self.update_impl();
        } else {
            self.set_impl();
        }
    }

    pub(super) fn is_set(&self) -> bool {
        !self.deadline.get().is_null()
    }

    pub(super) fn fire(&self) {
        if !self.is_set() {
            return;
        }
        self.deadline.set(TimeTicks::default());
        let delegate = self.delegate.borrow().clone();
        if let Some(delegate) = delegate {
            delegate();
        }
    }

    pub(super) fn update_impl(self: &Rc<Self>) {
        let new_deadline = self.deadline.get();
        self.deadline.set(TimeTicks::default());
        self.cancel_impl();
        self.deadline.set(new_deadline);
        self.set_impl();
    }
}
