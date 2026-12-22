// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection_alarms.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::internal::base::{RepeatingClosure, TimeDelta, TimeTicks};

/// QuicAlarmMultiplexer::Update preserves the original alarm if the
/// requested adjustment is smaller than this slot's granularity.
pub(super) fn update_alarm(deadline: &Cell<TimeTicks>, next: TimeTicks, granularity: TimeDelta) {
    if next.is_null() {
        deadline.set(TimeTicks::default());
        return;
    }
    // Go saturates the distance from the zero time.
    if !deadline.get().is_null()
        && (next - deadline.get()).in_microseconds().abs() < granularity.in_microseconds()
    {
        return;
    }
    deadline.set(next);
}

/// Expired alarms are ordered by deadline and then by the order in
/// QuicAlarmSlot. Inactive client features contribute no deadlines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum AlarmSlot {
    SendSlot = 0,
    AckSlot,
    RetransmissionSlot,
    MtuDiscovery,
    ProcessUndecryptablePacketsSlot,
    DiscardPreviousOneRTTKeysSlot,
    DiscardZeroRttDecryptionKeys,
    MultiPortProbing,
    IdleNetworkDetectorSlot,
    NetworkBlackholeDetectorSlot,
    PingSlot,
}

pub(super) const ALARM_SLOT_COUNT: usize = 11;

impl AlarmSlot {
    const ALL: [AlarmSlot; ALARM_SLOT_COUNT] = [
        AlarmSlot::SendSlot,
        AlarmSlot::AckSlot,
        AlarmSlot::RetransmissionSlot,
        AlarmSlot::MtuDiscovery,
        AlarmSlot::ProcessUndecryptablePacketsSlot,
        AlarmSlot::DiscardPreviousOneRTTKeysSlot,
        AlarmSlot::DiscardZeroRttDecryptionKeys,
        AlarmSlot::MultiPortProbing,
        AlarmSlot::IdleNetworkDetectorSlot,
        AlarmSlot::NetworkBlackholeDetectorSlot,
        AlarmSlot::PingSlot,
    ];
}

/// Both underlying alarms invoke FireAlarms. Arming an immediate wake-up
/// leaves an existing later task in its original position on the sequence.
#[derive(Default)]
pub(super) struct AlarmMultiplexer {
    pub(super) now_alarm: Rc<QuicChromeAlarm>,
    pub(super) later_alarm: Rc<QuicChromeAlarm>,
    pub(super) permanently_cancelled: Cell<bool>,
}

/// The underlying alarm uses quic_multiplexer_alarm_granularity_us,
/// separate from the granularity used to update an individual slot.
const MULTIPLEXER_ALARM_GRANULARITY: TimeDelta = TimeDelta::from_microseconds(1000);

impl AlarmMultiplexer {
    pub(super) fn new(factory: &QuicChromiumAlarmFactory, fire_alarms: RepeatingClosure) -> AlarmMultiplexer {
        AlarmMultiplexer {
            now_alarm: factory.create_alarm(fire_alarms.clone()),
            later_alarm: factory.create_alarm(fire_alarms),
            permanently_cancelled: Cell::new(false),
        }
    }

    pub(super) fn reschedule_underlying_alarms(&self, now: TimeTicks, deadlines: [TimeTicks; ALARM_SLOT_COUNT]) {
        if self.permanently_cancelled.get() {
            return;
        }
        let mut schedule_now = false;
        let mut later_deadline = TimeTicks::default();
        for deadline in deadlines {
            if deadline.is_null() {
                continue;
            }
            if deadline <= now {
                schedule_now = true;
            } else {
                later_deadline = earlier(later_deadline, deadline);
            }
        }
        if schedule_now && !self.now_alarm.is_set() {
            self.now_alarm.set(now);
        }
        if !schedule_now && self.now_alarm.is_set() {
            self.now_alarm.cancel();
        }
        if !later_deadline.is_null() {
            self.later_alarm.update(later_deadline, MULTIPLEXER_ALARM_GRANULARITY);
        } else {
            self.later_alarm.cancel();
        }
    }

    pub(super) fn cancel_all_alarms(&self) {
        self.permanently_cancelled.set(true);
        self.now_alarm.permanent_cancel();
        self.later_alarm.permanent_cancel();
    }
}

impl QuicConnection {
    pub(super) fn alarm_deadlines(&self) -> [TimeTicks; ALARM_SLOT_COUNT] {
        let mut deadlines = [TimeTicks::default(); ALARM_SLOT_COUNT];
        deadlines[AlarmSlot::SendSlot as usize] = self.send_alarm.get();
        deadlines[AlarmSlot::AckSlot as usize] = self.ack_alarm.get();
        deadlines[AlarmSlot::RetransmissionSlot as usize] = self.retransmission_alarm.get();
        deadlines[AlarmSlot::ProcessUndecryptablePacketsSlot as usize] =
            self.process_undecryptable_packets_alarm.get();
        deadlines[AlarmSlot::DiscardPreviousOneRTTKeysSlot as usize] = self.discard_previous_one_rtt_keys_alarm.get();
        deadlines[AlarmSlot::IdleNetworkDetectorSlot as usize] = self.idle_network_detector.alarm.get();
        deadlines[AlarmSlot::NetworkBlackholeDetectorSlot as usize] = self.blackhole_detector.alarm.get();
        deadlines[AlarmSlot::PingSlot as usize] = self.ping_manager.alarm.get();
        deadlines
    }

    /// QuicAlarmMultiplexer::FireAlarms collects expired slots, then invokes
    /// their callbacks in deadline order. An earlier callback can cancel a later
    /// slot, e.g. a loss timeout can remove the last in-flight packet.
    pub(super) fn fire_alarms(&self, now: TimeTicks, writer: Option<&ChromiumPacketWriter>) -> Result<(), QuicError> {
        if self.alarms.borrow().permanently_cancelled.get() || self.has_error() {
            return Ok(());
        }
        let deadlines = self.alarm_deadlines();
        let mut scheduled: Vec<AlarmSlot> =
            AlarmSlot::ALL.into_iter().filter(|slot| expired(deadlines[*slot as usize], now)).collect();
        // Stable, so equal deadlines keep the slot order.
        scheduled.sort_by_key(|slot| deadlines[*slot as usize]);
        for slot in scheduled {
            self.fire_alarm(slot, now, writer)?;
        }
        Ok(())
    }

    pub(super) fn fire_alarm(
        &self,
        slot: AlarmSlot,
        now: TimeTicks,
        writer: Option<&ChromiumPacketWriter>,
    ) -> Result<(), QuicError> {
        if self.alarm_deadlines()[slot as usize].is_null() {
            return Ok(());
        }
        match slot {
            AlarmSlot::SendSlot => {
                self.send_alarm.set(TimeTicks::default());
                return self.write_if_not_blocked(writer, now);
            }
            AlarmSlot::AckSlot => {
                self.ack_alarm.set(TimeTicks::default());
                if writer.map_or(true, |writer| writer.is_write_blocked()) {
                    // OnCanWrite consults the outstanding ACK timeout when the
                    // writer completes, even though the alarm itself has fired.
                    return Ok(());
                }
                return self.on_ack_alarm(writer, now);
            }
            AlarmSlot::RetransmissionSlot => {
                self.retransmission_alarm.set(TimeTicks::default());
                return self.on_retransmission_alarm(writer, now);
            }
            AlarmSlot::ProcessUndecryptablePacketsSlot => {
                return self.on_process_undecryptable_packets_alarm(writer, now);
            }
            AlarmSlot::DiscardPreviousOneRTTKeysSlot => {
                self.discard_previous_one_rtt_keys_alarm.set(TimeTicks::default());
                self.on_discard_previous_one_rtt_keys_alarm();
            }
            AlarmSlot::IdleNetworkDetectorSlot => {
                self.idle_network_detector.alarm.set(TimeTicks::default());
                return self.idle_network_detector.on_alarm(self, now);
            }
            AlarmSlot::NetworkBlackholeDetectorSlot => {
                self.blackhole_detector.alarm.set(TimeTicks::default());
                return self.blackhole_detector.on_alarm(self);
            }
            AlarmSlot::PingSlot => {
                self.ping_manager.alarm.set(TimeTicks::default());
                return self.ping_manager.on_alarm(self, writer, now);
            }
            AlarmSlot::MtuDiscovery | AlarmSlot::DiscardZeroRttDecryptionKeys | AlarmSlot::MultiPortProbing => {}
        }
        Ok(())
    }
}
