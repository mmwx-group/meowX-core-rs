// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_alarm_factory.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate::internal::base::{OneShotTimer, RepeatingClosure, SingleThreadTaskRunner, TimeTicks};

/// QuicChromeAlarm uses the session's default runner for its OneShotTimer.
/// The default value has no delegate and behaves as permanently cancelled.
#[derive(Default)]
pub(super) struct QuicChromeAlarm {
    pub(super) runner: Option<Rc<SingleThreadTaskRunner>>,
    pub(super) timer: OneShotTimer,
    pub(super) deadline: Cell<TimeTicks>,
    pub(super) delegate: RefCell<Option<RepeatingClosure>>,
}

impl QuicChromeAlarm {
    pub(super) fn set_impl(self: &Rc<Self>) {
        let delay = self.deadline.get() - TimeTicks::now();
        let Some(runner) = &self.runner else {
            return;
        };
        let weak = Rc::downgrade(self);
        self.timer.start(
            runner,
            delay,
            Box::new(move || {
                if let Some(alarm) = weak.upgrade() {
                    alarm.on_alarm();
                }
            }),
        );
    }

    pub(super) fn cancel_impl(&self) {
        self.timer.stop();
    }

    pub(super) fn on_alarm(self: &Rc<Self>) {
        // The task clock and transport clock can round at different points.
        if TimeTicks::now() < self.deadline.get() {
            self.set_impl();
            return;
        }
        self.fire();
    }
}

#[derive(Clone, Default)]
pub(super) struct QuicChromiumAlarmFactory {
    pub(super) task_runner: Option<Rc<SingleThreadTaskRunner>>,
}

impl QuicChromiumAlarmFactory {
    pub(super) fn create_alarm(&self, delegate: RepeatingClosure) -> Rc<QuicChromeAlarm> {
        Rc::new(QuicChromeAlarm {
            runner: self.task_runner.clone(),
            delegate: RefCell::new(Some(delegate)),
            ..Default::default()
        })
    }
}
