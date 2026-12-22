// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::fmt::Write;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

pub(super) const NUM_RTOS_FOR_BLACKHOLE_DETECTION: usize = 5;

impl QuicConnection {
    /// The session owns liveness_testing_in_progress_. The connection only
    /// decides whether to probe and queues the packet for the socket writer.
    pub(super) fn maybe_test_liveness(&self, now: TimeTicks) -> bool {
        if self.encryption_level.get() != EncryptionLevel::Application {
            return false;
        }
        let idle_network_deadline = self.idle_network_detector.get_idle_network_deadline();
        if idle_network_deadline.is_null() {
            return false;
        }
        if now > idle_network_deadline {
            // Chromium does not send the CIDT option for this proxy.
            return false;
        }
        let timeout = idle_network_deadline - now;
        if timeout + timeout > self.idle_network_detector.idle_network_timeout.get() {
            return false;
        }
        if !self.sent.is_less_than_three_ptos(timeout) {
            return false;
        }
        self.probe_pending.set(true);
        self.visitor().signal();
        true
    }

    pub(super) fn on_retransmission_alarm(
        &self,
        writer: Option<&ChromiumPacketWriter>,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        // ScopedRetransmissionTimeoutIndicator covers loss and PTO callbacks,
        // including the path where the socket cannot accept another write.
        self.in_probe_time_out.set(true);
        let result = self.handle_retransmission_timeout(writer, now);
        self.in_probe_time_out.set(false);
        result
    }

    fn handle_retransmission_timeout(
        &self,
        writer: Option<&ChromiumPacketWriter>,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        if self.has_error() {
            return Ok(());
        }
        let mut previous_created_packet_number = self.creator.packet_number.get();
        let retransmission_mode = self.sent.on_retransmission_timeout(now);
        if retransmission_mode == RetransmissionTimeoutMode::PtoMode {
            const NUM_PACKET_NUMBERS_TO_SKIP: u64 = 1;
            self.creator.skip_n_packet_numbers(
                NUM_PACKET_NUMBERS_TO_SKIP,
                self.sent.least_packet_awaited_by_peer(self.encryption_level.get()),
                self.sent.estimate_max_packets_in_flight(self.max_packet_length()),
            );
            previous_created_packet_number = previous_created_packet_number.wrapping_add(NUM_PACKET_NUMBERS_TO_SKIP);
        }
        if !self.sent.unacked.has_in_flight_packets() && self.blackhole_detector.is_detection_in_progress() {
            self.blackhole_detector.stop_detection(false);
        }
        self.write_if_not_blocked(writer, now)?;
        self.check_error()?;

        // New data sent above consumes the pending timer transmission first.
        if writer.is_some() {
            self.sent.maybe_send_probe_packet(now);
            self.check_error()?;
            if self.creator.packet_number.get() == previous_created_packet_number
                && retransmission_mode == RetransmissionTimeoutMode::PtoMode
                && !self.visitor().willing_and_able_to_write()
            {
                let (space, earliest) = self.sent.get_earliest_packet_sent_time_for_pto();
                if !earliest.is_null() {
                    self.send_ping_at_level(self.get_encryption_level_to_send_ping_for_space(space), writer, now)?;
                } else if self.framer.has_encrypter(EncryptionLevel::Handshake) {
                    self.send_ping_at_level(EncryptionLevel::Handshake, writer, now)?;
                } else if self.framer.has_encrypter(EncryptionLevel::Initial) {
                    self.send_ping_at_level(EncryptionLevel::Initial, writer, now)?;
                }
            }
        }
        if !self.has_queued_data() && self.retransmission_alarm.get().is_null() {
            self.set_retransmission_alarm(now);
        }
        Ok(())
    }

    pub(super) fn get_path_mtu_reduction_deadline(&self, now: TimeTicks) -> TimeTicks {
        if self.previous_validated_mtu.get() == 0 {
            return TimeTicks::default();
        }
        let delay = self.sent.get_mtu_reduction_delay(NUM_RTOS_FOR_BLACKHOLE_DETECTION);
        if delay.is_zero() {
            return TimeTicks::default();
        }
        now + delay
    }

    pub(super) fn maybe_revert_to_previous_mtu(&self) -> bool {
        if self.previous_validated_mtu.get() == 0 {
            return false;
        }
        self.set_max_packet_length(self.previous_validated_mtu.get() as u64);
        // This client's MTU discoverer and its alarm are already disabled.
        self.previous_validated_mtu.set(0);
        true
    }

    pub(super) fn set_network_timeouts(&self, handshake_timeout: TimeDelta, mut idle_timeout: TimeDelta) {
        if idle_timeout > TimeDelta::from_seconds(1) {
            idle_timeout = idle_timeout - TimeDelta::from_seconds(1);
        }
        self.idle_network_detector.set_timeouts(handshake_timeout, idle_timeout);
    }

    pub(super) fn set_keep_alive_ping_timeout(&self, keep_alive_ping_timeout: TimeDelta) {
        self.ping_manager.set_keep_alive_timeout(keep_alive_ping_timeout);
    }

    pub(super) fn set_ping_alarm(&self, now: TimeTicks) {
        if self.has_error() {
            return;
        }
        self.ping_manager.set_alarm(now, self.visitor().should_keep_connection_alive());
    }

    pub(super) fn set_retransmission_alarm(&self, now: TimeTicks) {
        if self.has_error() {
            self.retransmission_alarm.set(TimeTicks::default());
            return;
        }
        if self.creator.flusher_attached.get() {
            self.pending_retransmission_alarm.set(true);
            return;
        }
        let deadline = self.get_retransmission_deadline(now);
        if !self.is_handshake_confirmed() {
            let (_, earliest_sent) = self.sent.get_earliest_packet_sent_time_for_pto();
            let current = self.retransmission_alarm.get();
            if earliest_sent.is_null() && !current.is_null() && deadline > current {
                return;
            }
        }
        update_alarm(&self.retransmission_alarm, deadline, ALARM_GRANULARITY);
    }

    pub(super) fn on_forward_progress_made(&self, now: TimeTicks) {
        if self.has_error() {
            return;
        }
        if self.is_path_degrading.get() {
            self.stats.num_forward_progress_after_path_degrading.add(1);
            self.is_path_degrading.set(false);
        }
        if self.sent.unacked.has_in_flight_packets() {
            self.blackhole_detector.restart_detection(
                self.get_path_degrading_deadline(now),
                self.get_network_blackhole_deadline(now),
                self.get_path_mtu_reduction_deadline(now),
            );
        } else {
            self.blackhole_detector.stop_detection(false);
        }
    }

    pub(super) fn on_path_degrading_detected(&self) {
        self.is_path_degrading.set(true);
        self.visitor().on_path_degrading();
        self.stats.num_path_degrading.add(1);
    }

    pub(super) fn on_blackhole_detected(&self) -> Result<(), QuicError> {
        if !self.sent.unacked.has_in_flight_packets() {
            return Ok(());
        }
        Err(new_connection_close_frame(Q_TOO_MANY_RTOS, 0, "Network blackhole detected", 0).into())
    }

    pub(super) fn on_path_mtu_reduction_detected(&self) {
        self.maybe_revert_to_previous_mtu();
    }

    pub(super) fn on_handshake_timeout(&self, now: TimeTicks) -> Result<(), QuicError> {
        let duration = now - self.stats.start.get();
        let error_details = format!(
            "Handshake timeout expired after {}. Timeout:{} {}",
            delta_debugging_value(duration),
            delta_debugging_value(self.idle_network_detector.handshake_timeout.get()),
            self.undecryptable_packets_info(),
        );
        Err(new_connection_close_frame(Q_HANDSHAKE_TIMEOUT, 0, error_details, 0).into())
    }

    pub(super) fn on_idle_network_detected(&self, now: TimeTicks) -> Result<(), QuicError> {
        let duration = now - self.idle_network_detector.last_network_activity_time();
        let mut error_details = format!(
            "No recent network activity after {}. Timeout:{}",
            delta_debugging_value(duration),
            delta_debugging_value(self.idle_network_detector.idle_network_timeout.get()),
        );
        if !self.is_handshake_complete() {
            error_details += " ";
            error_details += &self.undecryptable_packets_info();
        }
        let has_consecutive_pto = self.sent.consecutive_pto.get() > 0;
        if has_consecutive_pto || self.visitor().should_keep_connection_alive() {
            if !has_consecutive_pto {
                error_details += ", ";
                error_details += &self.visitor().get_streams_info_for_logging(now);
            }
            self.silent.set(false);
            return Err(new_connection_close_frame(Q_NETWORK_IDLE_TIMEOUT, 0, error_details, 0).into());
        }
        self.silent.set(self.silent_idle_timeout.get());
        Err(new_connection_close_frame(Q_NETWORK_IDLE_TIMEOUT, 0, error_details, 0).into())
    }

    pub(super) fn on_keep_alive_timeout(
        &self,
        writer: Option<&ChromiumPacketWriter>,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        if !self.retransmission_alarm.get().is_null() || !self.visitor().should_keep_connection_alive() {
            return Ok(());
        }
        self.send_ping_at_level(self.framer.get_encryption_level_to_send_application_data(), writer, now)
    }

    pub(super) fn get_path_degrading_deadline(&self, now: TimeTicks) -> TimeTicks {
        if !self.should_detect_path_degrading() {
            return TimeTicks::default();
        }
        now + self.sent.get_path_degrading_delay()
    }

    pub(super) fn should_detect_path_degrading(&self) -> bool {
        if self.has_error() {
            return false;
        }
        self.is_handshake_confirmed() && !self.is_path_degrading.get()
    }

    pub(super) fn get_network_blackhole_deadline(&self, now: TimeTicks) -> TimeTicks {
        if !self.should_detect_blackhole() {
            return TimeTicks::default();
        }
        let blackhole_delay = self.sent.get_network_blackhole_delay(NUM_RTOS_FOR_BLACKHOLE_DETECTION);
        if !self.should_detect_path_degrading() {
            return now + blackhole_delay;
        }
        now + calculate_network_blackhole_delay(
            blackhole_delay,
            self.sent.get_path_degrading_delay(),
            self.sent.pto_delay(),
        )
    }

    pub(super) fn should_detect_blackhole(&self) -> bool {
        if self.has_error() {
            return false;
        }
        if !self.is_handshake_confirmed() {
            return false;
        }
        // The client uses default_enable_5rto_blackhole_detection.
        self.is_handshake_complete()
    }

    pub(super) fn get_retransmission_deadline(&self, now: TimeTicks) -> TimeTicks {
        if !self.is_handshake_confirmed()
            && self.stats.pto_count.get() == 0
            && !self.framer.has_decrypter(EncryptionLevel::Handshake)
            && !self.undecryptable_packets.borrow().is_empty()
        {
            return now + ALARM_GRANULARITY;
        }
        self.sent.get_retransmission_time(now)
    }

    pub(super) fn undecryptable_packets_info(&self) -> String {
        let packets = self.undecryptable_packets.borrow();
        let mut info = format!("num_undecryptable_packets: {} {{", packets.len());
        for p in packets.iter() {
            let _ = write!(info, "[{}, {}]", p.encryption_level, p.packet.len());
        }
        info.push('}');
        info
    }
}

pub(super) fn calculate_network_blackhole_delay(
    blackhole_delay: TimeDelta,
    path_degrading_delay: TimeDelta,
    pto_delay: TimeDelta,
) -> TimeDelta {
    let min_delay = path_degrading_delay + pto_delay + pto_delay;
    max_delta(min_delay, blackhole_delay)
}
