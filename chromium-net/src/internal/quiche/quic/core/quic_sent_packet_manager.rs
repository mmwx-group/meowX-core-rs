// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_sent_packet_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{self, TimeDelta, TimeTicks};

pub(super) const DEFAULT_RETRANSMISSION_TIME: TimeDelta = TimeDelta::from_milliseconds(500);
pub(super) const MIN_HANDSHAKE_TIMEOUT: TimeDelta = TimeDelta::from_milliseconds(10);
pub(super) const DEFAULT_MAX_TAIL_LOSS_PROBES: usize = 2;
pub(super) const PTO_MULTIPLIER_WITHOUT_RTT_SAMPLES: i64 = 3;
pub(super) const NUM_PROBE_TIMEOUTS_FOR_PATH_DEGRADING_DELAY: i64 = 4;
pub(super) const MIN_TAIL_LOSS_PROBE_TIMEOUT: TimeDelta = TimeDelta::from_milliseconds(10);
pub(super) const FIRST_PTO_SRTT_MULTIPLIER: f64 = 1.5;
pub(super) const PTO_RTT_VAR_MULTIPLIER: i64 = 2;
pub(super) const MAX_TRACKED_PACKETS: u64 = 10000;

pub(super) fn should_force_retransmission(typ: TransmissionType) -> bool {
    typ == TransmissionType::HandshakeRetransmission || typ == TransmissionType::PtoRetransmission
}

/// EnableIetfPtoAndLossDetection disables the legacy handshake mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub(super) enum RetransmissionTimeoutMode {
    LossMode = 1,
    PtoMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub(super) enum AckResult {
    PacketsNewlyAcked = 0,
    NoPacketsNewlyAcked,
    UnsentPacketsAcked,
    UnackablePacketsAcked,
    PacketsAckedInWrongPacketNumberSpace,
}

/// QuicSentPacketManager::NetworkChangeVisitor. The connection implements it.
pub(super) trait NetworkChangeVisitor {
    fn on_path_mtu_increased(&self, packet_size: u16);
}

/// Acknowledgments and losses call into the session, which can send packets
/// through this same manager. So every method takes a shared reference.
pub(super) struct SentPacketManager {
    pub(super) unacked: UnackedPacketMap,
    pub(super) stats: Rc<QuicConnectionStats>,
    pub(super) network_change_visitor: RefCell<Option<Weak<dyn NetworkChangeVisitor>>>,
    pub(super) rtt: Rc<RefCell<RttStats>>,
    pub(super) loss: RefCell<UberLossAlgorithm>,
    pub(super) pending_timer_transmission_count: Cell<usize>,
    pub(super) acked: RefCell<Vec<AckedPacket>>,
    pub(super) lost: RefCell<Vec<LostPacket>>,
    pub(super) largest_newly_acked: Cell<u64>,
    pub(super) largest_mtu_acked: Cell<u16>,
    pub(super) pacing: RefCell<PacingSender>,
    pub(super) handshake_finished: Cell<bool>,
    pub(super) sustained_bandwidth_recorder: RefCell<SustainedBandwidthRecorder>,
    pub(super) largest_packet_peer_knows_is_acked: Cell<u64>,
    pub(super) largest_packets_peer_knows_is_acked: Cell<[u64; SPACE_COUNT]>,
    pub(super) peer_max_ack_delay: Cell<TimeDelta>,
    pub(super) last_ack_frame: RefCell<AckFrame>,
    pub(super) rtt_updated: Cell<bool>,
    /// The index of the next interval of last_ack_frame, counted from 1. Zero
    /// is the -1 of Go.
    pub(super) acked_packets_iter: Cell<usize>,
    pub(super) consecutive_pto: Cell<u32>,
    pub(super) handshake_acked: Cell<bool>,
    pub(super) zero_rtt_acked: Cell<bool>,
    pub(super) one_rtt_acked: Cell<bool>,
}

impl SentPacketManager {
    pub(super) fn new(stats: Rc<QuicConnectionStats>) -> Rc<SentPacketManager> {
        let rtt = Rc::new(RefCell::new(RttStats::new()));
        Rc::new(SentPacketManager {
            unacked: UnackedPacketMap::new(),
            network_change_visitor: RefCell::default(),
            loss: RefCell::new(UberLossAlgorithm::new()),
            pending_timer_transmission_count: Cell::default(),
            acked: RefCell::default(),
            lost: RefCell::default(),
            largest_newly_acked: Cell::new(NO_PACKET_NUMBER),
            largest_mtu_acked: Cell::default(),
            pacing: RefCell::new(PacingSender::new(rtt.clone(), stats.clone())),
            handshake_finished: Cell::default(),
            sustained_bandwidth_recorder: RefCell::default(),
            largest_packet_peer_knows_is_acked: Cell::new(NO_PACKET_NUMBER),
            largest_packets_peer_knows_is_acked: Cell::new([NO_PACKET_NUMBER; SPACE_COUNT]),
            peer_max_ack_delay: Cell::new(DEFAULT_PEER_DELAYED_ACK_TIME),
            last_ack_frame: RefCell::new(AckFrame { largest_acked: NO_PACKET_NUMBER, ..Default::default() }),
            rtt_updated: Cell::default(),
            acked_packets_iter: Cell::default(),
            consecutive_pto: Cell::default(),
            handshake_acked: Cell::default(),
            zero_rtt_acked: Cell::default(),
            one_rtt_acked: Cell::default(),
            stats,
            rtt,
        })
    }

    /// The proxy sends ORIG and no independent congestion, pacing or loss
    /// options. RTT and ACK delay are the variable client inputs here.
    pub(super) fn set_from_config(&self, config: &QuicConfig) {
        let initial_rtt = &config.initial_round_trip_time_us;
        if initial_rtt.has_receive_value && initial_rtt.receive_value > 0 {
            self.set_initial_rtt(microseconds(initial_rtt.receive_value as i64));
        } else if initial_rtt.has_send_value && initial_rtt.send_value > 0 {
            self.set_initial_rtt(microseconds(initial_rtt.send_value as i64));
        }
        if config.max_ack_delay_ms.has_receive_value {
            self.peer_max_ack_delay.set(TimeDelta::from_milliseconds(config.max_ack_delay_ms.receive_value as i64));
        }
    }

    pub(super) fn set_handshake_confirmed(&self) {
        if !self.handshake_finished.get() {
            self.handshake_finished.set(true);
            self.neuter_handshake_packets();
        }
    }

    fn post_process_newly_acked_packets(
        &self,
        ack_receive_time: TimeTicks,
        rtt_updated: bool,
        prior_bytes_in_flight: u64,
    ) {
        let ack_delay_time = self.last_ack_frame.borrow().ack_delay_time;
        self.unacked.notify_aggregated_stream_frame_acked(ack_delay_time);
        self.invoke_loss_detection(ack_receive_time);
        self.maybe_invoke_congestion_event(rtt_updated, prior_bytes_in_flight, ack_receive_time);
        self.unacked.remove_obsolete_packets();

        {
            let pacing = self.pacing.borrow();
            let sender = &pacing.sender;
            self.sustained_bandwidth_recorder.borrow_mut().record_estimate(
                sender.in_recovery(),
                sender.in_slow_start(),
                sender.bandwidth_estimate(),
                ack_receive_time,
                base::time_now(),
                self.rtt.borrow().smoothed,
            );
        }

        if rtt_updated {
            if self.consecutive_pto.get() > self.stats.max_consecutive_rto_with_forward_progress.get() {
                self.stats.max_consecutive_rto_with_forward_progress.set(self.consecutive_pto.get());
            }
            self.consecutive_pto.set(0);
        }
        self.last_ack_frame.borrow_mut().packets.remove_up_to(self.unacked.least.get());
    }

    fn maybe_invoke_congestion_event(&self, rtt_updated: bool, prior_in_flight: u64, event_time: TimeTicks) {
        let mut acked = self.acked.borrow_mut();
        let mut lost = self.lost.borrow_mut();
        if !rtt_updated && acked.is_empty() && lost.is_empty() {
            return;
        }
        self.pacing.borrow_mut().on_congestion_event(rtt_updated, prior_in_flight, event_time, &acked, &lost);
        acked.clear();
        lost.clear();
    }

    pub(super) fn mark_initial_packets_for_retransmission(&self) {
        self.mark_level_for_retransmission(EncryptionLevel::Initial, TransmissionType::AllInitialRetransmission);
    }

    pub(super) fn mark_zero_rtt_packets_for_retransmission(&self) {
        self.mark_level_for_retransmission(EncryptionLevel::EarlyData, TransmissionType::AllZeroRTTRetransmission);
    }

    /// The loop shared by MarkInitialPacketsForRetransmission and
    /// MarkZeroRttPacketsForRetransmission.
    fn mark_level_for_retransmission(&self, level: EncryptionLevel, typ: TransmissionType) {
        if self.unacked.packets.borrow().empty() {
            return;
        }
        let first = self.unacked.least.get();
        let largest_sent_packet = self.unacked.largest_sent.get();
        for packet_number in first..=largest_sent_packet {
            if self.unacked.get_transmission_info(packet_number).level == level {
                self.unacked.remove_from_in_flight(packet_number);
                if self.has_retransmittable_frames(packet_number) {
                    self.mark_for_retransmission(packet_number, typ, TimeTicks::default());
                }
            }
        }
    }

    fn has_retransmittable_frames(&self, packet_number: u64) -> bool {
        self.unacked.has_retransmittable_frames(&self.unacked.get_transmission_info(packet_number))
    }

    pub(super) fn neuter_unencrypted_packets(&self) {
        self.unacked.neuter_unencrypted_packets();
        self.consecutive_pto.set(0);
        self.loss.borrow_mut().reset_loss_detection(PacketNumberSpace::InitialData);
    }

    pub(super) fn neuter_handshake_packets(&self) {
        self.unacked.neuter_handshake_packets();
        self.consecutive_pto.set(0);
        self.loss.borrow_mut().reset_loss_detection(PacketNumberSpace::HandshakeData);
    }

    pub(super) fn should_add_max_ack_delay(&self, space: PacketNumberSpace) -> bool {
        space == PacketNumberSpace::ApplicationData
    }

    pub(super) fn get_earliest_packet_sent_time_for_pto(&self) -> (PacketNumberSpace, TimeTicks) {
        let mut space = PacketNumberSpace::SpaceCount;
        let mut earliest_sent_time = TimeTicks::default();
        for i in PacketNumberSpace::ALL {
            let sent_time = self.unacked.get_last_in_flight_packet_sent_time(i);
            if !self.handshake_finished.get() && i == PacketNumberSpace::ApplicationData {
                continue;
            }
            if sent_time.is_null() || !earliest_sent_time.is_null() && earliest_sent_time <= sent_time {
                continue;
            }
            earliest_sent_time = sent_time;
            space = i;
        }
        (space, earliest_sent_time)
    }

    pub(super) fn mark_for_retransmission(&self, packet_number: u64, typ: TransmissionType, now: TimeTicks) {
        if should_force_retransmission(typ) {
            // A longer header or a smaller payload limit may prevent a full
            // retransmission. Leave the original packet outstanding in that case.
            if !self.unacked.retransmit_frames(packet_number, typ, now) {
                return;
            }
        } else {
            self.unacked.notify_frames_lost(packet_number, typ);
            let mut info = self.unacked.get_transmission_info_mut(packet_number);
            if !info.frames.is_empty() {
                if typ == TransmissionType::LossRetransmission {
                    info.first_sent_after_loss = self.unacked.largest_sent.get() + 1;
                } else {
                    info.first_sent_after_loss = NO_PACKET_NUMBER;
                }
            }
        }
        self.unacked.get_transmission_info_mut(packet_number).state = retransmission_type_to_packet_state(typ);
    }

    fn record_one_spurious_retransmission(&self, bytes: u16) {
        self.stats.bytes_spuriously_retransmitted.add(bytes as u64);
        self.stats.packets_spuriously_retransmitted.add(1);
    }

    pub(super) fn mark_packet_handled(
        &self,
        packet_number: u64,
        ack_receive_time: TimeTicks,
        ack_delay_time: TimeDelta,
        receive_timestamp: TimeTicks,
    ) {
        let transmission_type = self.unacked.get_transmission_info(packet_number).transmission_type;
        if transmission_type == TransmissionType::NotRetransmission {
            self.unacked.maybe_aggregate_acked_stream_frame(packet_number, ack_delay_time, receive_timestamp);
        } else {
            self.unacked.notify_aggregated_stream_frame_acked(ack_delay_time);
            let new_data_acked = self.unacked.notify_frames_acked(packet_number, ack_delay_time, receive_timestamp);
            if !new_data_acked && transmission_type != TransmissionType::NotRetransmission {
                self.record_one_spurious_retransmission(self.unacked.get_transmission_info(packet_number).bytes);
            }
        }

        let (state, level, bytes) = {
            let info = self.unacked.get_transmission_info(packet_number);
            (info.state, info.level, info.bytes)
        };
        if state == SentPacketState::PacketLost {
            let space = get_packet_number_space(level);
            let previous_largest_acked = self.unacked.get_largest_acked_of_packet_number_space(space);
            self.loss.borrow_mut().spurious_loss_detected(
                &self.unacked,
                &self.rtt.borrow(),
                ack_receive_time,
                packet_number,
                previous_largest_acked,
            );
            self.stats.packet_spuriously_detected_lost.add(1);
        }

        if bytes > self.largest_mtu_acked.get() {
            let visitor = self.network_change_visitor.borrow().as_ref().and_then(Weak::upgrade);
            if let Some(visitor) = visitor {
                self.largest_mtu_acked.set(bytes);
                visitor.on_path_mtu_increased(bytes);
            }
        }
        self.unacked.remove_from_in_flight(packet_number);
        self.unacked.remove_retransmittability(packet_number);
        self.unacked.get_transmission_info_mut(packet_number).state = SentPacketState::PacketAcked;
    }

    /// The client uses pacing on its single path. It sends no DATAGRAM,
    /// ACK_FREQUENCY or ECN-marked packets.
    pub(super) fn on_packet_sent(
        &self,
        packet: &mut SerializedPacket,
        sent_time: TimeTicks,
        has_retransmittable_data: bool,
        measure_rtt: bool,
    ) -> bool {
        let packet_number = packet.packet_number;
        if self.pending_timer_transmission_count.get() > 0 {
            self.pending_timer_transmission_count.sub(1);
        }
        let in_flight = has_retransmittable_data;
        self.pacing.borrow_mut().on_packet_sent(
            sent_time,
            self.unacked.bytes_in_flight.get(),
            packet_number,
            packet.encrypted_length as u64,
            has_retransmittable_data,
        );
        self.unacked.add_sent_packet(packet, sent_time, in_flight, measure_rtt);
        in_flight
    }

    pub(super) fn on_retransmission_timeout(&self, now: TimeTicks) -> RetransmissionTimeoutMode {
        let mode = self.get_retransmission_mode();
        match mode {
            RetransmissionTimeoutMode::LossMode => {
                self.stats.loss_timeout_count.add(1);
                let prior_in_flight = self.unacked.bytes_in_flight.get();
                self.invoke_loss_detection(now);
                self.maybe_invoke_congestion_event(false, prior_in_flight, now);
            }
            RetransmissionTimeoutMode::PtoMode => {
                self.stats.pto_count.add(1);
                if !self.handshake_finished.get() {
                    self.stats.crypto_retransmit_count.add(1);
                }
                self.consecutive_pto.add(1);
                self.pending_timer_transmission_count.set(1);
            }
        }
        mode
    }

    /// Keep packet numbers across the callbacks. A retransmission can relocate
    /// the unacked packet deque before the next packet is processed.
    pub(super) fn maybe_send_probe_packet(&self, now: TimeTicks) {
        if self.pending_timer_transmission_count.get() == 0 {
            return;
        }
        let (space, earliest) = self.get_earliest_packet_sent_time_for_pto();
        if earliest.is_null() {
            return;
        }
        let mut probing_packets = Vec::with_capacity(1);
        if !self.unacked.packets.borrow().empty() {
            for packet_number in self.unacked.least.get()..=self.unacked.largest_sent.get() {
                if self.is_outstanding_in_space(packet_number, space) {
                    probing_packets.push(packet_number);
                    if probing_packets.len() == self.pending_timer_transmission_count.get() {
                        break;
                    }
                }
            }
        }
        for retransmission in probing_packets {
            self.mark_for_retransmission(retransmission, TransmissionType::PtoRetransmission, now);
        }
    }

    fn is_outstanding_in_space(&self, packet_number: u64, space: PacketNumberSpace) -> bool {
        let info = self.unacked.get_transmission_info(packet_number);
        info.state == SentPacketState::Outstanding
            && self.unacked.has_retransmittable_frames(&info)
            && get_packet_number_space(info.level) == space
    }

    pub(super) fn retransmit_data_of_space_if_any(&self, space: PacketNumberSpace, now: TimeTicks) {
        if self.unacked.get_last_in_flight_packet_sent_time(space).is_null() {
            return;
        }
        if self.unacked.packets.borrow().empty() {
            return;
        }
        for packet_number in self.unacked.least.get()..=self.unacked.largest_sent.get() {
            if self.is_outstanding_in_space(packet_number, space) {
                if self.pending_timer_transmission_count.get() == 0 {
                    self.pending_timer_transmission_count.set(1);
                }
                self.mark_for_retransmission(packet_number, TransmissionType::PtoRetransmission, now);
                return;
            }
        }
    }

    pub(super) fn get_retransmission_mode(&self) -> RetransmissionTimeoutMode {
        if !self.loss.borrow().get_loss_timeout().is_null() {
            return RetransmissionTimeoutMode::LossMode;
        }
        RetransmissionTimeoutMode::PtoMode
    }

    pub(super) fn invoke_loss_detection(&self, now: TimeTicks) {
        if let Some(last) = self.acked.borrow().last() {
            self.largest_newly_acked.set(last.number);
        }
        let detection_stats = self.loss.borrow_mut().detect_losses(
            &self.unacked,
            now,
            &self.rtt.borrow(),
            self.largest_newly_acked.get(),
            &self.acked.borrow(),
            &mut self.lost.borrow_mut(),
        );
        if detection_stats.sent_packets_max_sequence_reordering
            > self.stats.sent_packets_max_sequence_reordering.get()
        {
            self.stats
                .sent_packets_max_sequence_reordering
                .set(detection_stats.sent_packets_max_sequence_reordering);
        }
        self.stats
            .sent_packets_num_borderline_time_reorderings
            .add(detection_stats.sent_packets_num_borderline_time_reorderings);
        self.stats.total_loss_detection_response_time.add(detection_stats.total_loss_detection_response_time);

        let mut i = 0;
        loop {
            let Some(packet) = self.lost.borrow().get(i).copied() else {
                break;
            };
            self.stats.packets_lost.add(1);
            self.unacked.remove_from_in_flight(packet.number);
            self.mark_for_retransmission(packet.number, TransmissionType::LossRetransmission, now);
            i += 1;
        }
    }

    pub(super) fn maybe_update_rtt(
        &self,
        largest_acked: u64,
        ack_delay_time: TimeDelta,
        ack_receive_time: TimeTicks,
    ) -> bool {
        if !self.unacked.is_unacked(largest_acked) {
            return false;
        }
        let (sent, state) = {
            let info = self.unacked.get_transmission_info(largest_acked);
            (info.sent, info.state)
        };
        if sent.is_null() {
            return false;
        }
        if state == SentPacketState::NotContributingRTT {
            return false;
        }
        let send_delta = ack_receive_time - sent;
        let mut rtt = self.rtt.borrow_mut();
        let min_rtt_available = !rtt.minimum.is_zero();
        rtt.update_rtt(send_delta, ack_delay_time, ack_receive_time);
        if !min_rtt_available && !rtt.minimum.is_zero() {
            self.loss.borrow_mut().on_min_rtt_available();
        }
        // The manager reports that an RTT sample was attempted even when
        // RttStats rejected the delta (for example a coarse clock reading).
        true
    }

    pub(super) fn time_until_send(&self, now: TimeTicks) -> TimeDelta {
        if self.pending_timer_transmission_count.get() > 0 {
            return TimeDelta::ZERO;
        }
        self.pacing.borrow().time_until_send(now, self.unacked.bytes_in_flight.get())
    }

    pub(super) fn get_retransmission_time(&self, now: TimeTicks) -> TimeTicks {
        if !self.unacked.has_in_flight_packets() && self.peer_completed_address_validation() {
            return TimeTicks::default();
        }
        if self.pending_timer_transmission_count.get() > 0 {
            return TimeTicks::default();
        }
        match self.get_retransmission_mode() {
            RetransmissionTimeoutMode::LossMode => self.loss.borrow().get_loss_timeout(),
            RetransmissionTimeoutMode::PtoMode => {
                let (space, mut earliest_right_edge) = self.get_earliest_packet_sent_time_for_pto();
                if earliest_right_edge.is_null() {
                    earliest_right_edge = now;
                }
                if space == PacketNumberSpace::ApplicationData && self.consecutive_pto.get() == 0 {
                    let first_application_info = self
                        .unacked
                        .get_first_in_flight_transmission_info_of_space(PacketNumberSpace::ApplicationData);
                    if let Some(first) = first_application_info {
                        let sent = self.unacked.get_transmission_info(first).sent;
                        let srtt = self.rtt.borrow().smoothed_or_initial_rtt();
                        return later(
                            now,
                            later(
                                sent + self.probe_timeout_delay(space),
                                earliest_right_edge + scale_delta(srtt, FIRST_PTO_SRTT_MULTIPLIER),
                            ),
                        );
                    }
                }
                later(now, earliest_right_edge + self.probe_timeout_delay(space))
            }
        }
    }

    pub(super) fn get_path_degrading_delay(&self) -> TimeDelta {
        self.pto_delay() * NUM_PROBE_TIMEOUTS_FOR_PATH_DEGRADING_DELAY
    }

    pub(super) fn get_network_blackhole_delay(&self, num_rtos_for_blackhole_detection: usize) -> TimeDelta {
        self.get_n_consecutive_retransmission_timeout_delay(
            DEFAULT_MAX_TAIL_LOSS_PROBES + num_rtos_for_blackhole_detection,
        )
    }

    pub(super) fn get_mtu_reduction_delay(&self, num_rtos_for_blackhole_detection: usize) -> TimeDelta {
        self.get_network_blackhole_delay(num_rtos_for_blackhole_detection / 2)
    }

    pub(super) fn probe_timeout_delay(&self, space: PacketNumberSpace) -> TimeDelta {
        let rtt = self.rtt.borrow();
        if rtt.smoothed.is_zero() {
            return self
                .back_off_pto(max_delta(rtt.initial * PTO_MULTIPLIER_WITHOUT_RTT_SAMPLES, MIN_HANDSHAKE_TIMEOUT));
        }
        let mut pto_delay = rtt.smoothed + max_delta(rtt.mean_deviation * PTO_RTT_VAR_MULTIPLIER, ALARM_GRANULARITY);
        if self.should_add_max_ack_delay(space) {
            pto_delay = pto_delay + self.peer_max_ack_delay.get();
        }
        self.back_off_pto(pto_delay)
    }

    /// Saturate before applying the backoff.
    pub(super) fn back_off_pto(&self, delay: TimeDelta) -> TimeDelta {
        let consecutive_pto = self.consecutive_pto.get();
        if consecutive_pto >= 63
            || delay.in_microseconds() > INFINITE_DURATION.in_microseconds() >> consecutive_pto
        {
            return INFINITE_DURATION;
        }
        microseconds(delay.in_microseconds() << consecutive_pto)
    }

    pub(super) fn estimate_max_packets_in_flight(&self, max_packet_length: usize) -> u64 {
        self.pacing.borrow().sender.get_congestion_window() / max_packet_length as u64
    }

    pub(super) fn on_ack_frame_start(
        &self,
        largest_acked: u64,
        mut ack_delay_time: TimeDelta,
        ack_receive_time: TimeTicks,
    ) {
        if self.handshake_finished.get() && ack_delay_time > self.peer_max_ack_delay.get() {
            ack_delay_time = self.peer_max_ack_delay.get();
        }
        self.rtt_updated.set(self.maybe_update_rtt(largest_acked, ack_delay_time, ack_receive_time));
        let mut last_ack_frame = self.last_ack_frame.borrow_mut();
        last_ack_frame.ack_delay_time = ack_delay_time;
        self.acked_packets_iter.set(last_ack_frame.packets.num_intervals());
    }

    pub(super) fn on_ack_range(&self, mut start: u64, mut end: u64) {
        let mut last_ack_frame = self.last_ack_frame.borrow_mut();
        // The largest ACK survives trimming even if no ranges remain.
        if last_ack_frame.largest_acked == NO_PACKET_NUMBER || end > last_ack_frame.largest_acked + 1 {
            self.unacked.increase_largest_acked(end - 1);
            last_ack_frame.largest_acked = end - 1;
        }
        let least_unacked = self.unacked.least.get();
        if end <= least_unacked {
            return;
        }
        // Bound work by locally tracked packets even when the peer's range
        // stretches back to the very first packet.
        start = max_bytes(start, least_unacked);
        let mut acked = self.acked.borrow_mut();
        loop {
            let interval = match self.acked_packets_iter.get() {
                0 => None,
                iter => Some(last_ack_frame.packets.0[iter - 1]),
            };
            let newly_acked_start = interval.map_or(start, |i| max_bytes(start, i.hi));
            for number in (newly_acked_start..end).rev() {
                acked.push(AckedPacket { number, ..Default::default() });
            }
            let Some(interval) = interval else {
                return;
            };
            if start > interval.lo {
                return;
            }
            end = min_bytes(end, interval.lo);
            self.acked_packets_iter.sub(1);
            if start >= end {
                break;
            }
        }
    }

    pub(super) fn on_ack_frame_end(
        &self,
        ack_receive_time: TimeTicks,
        ack_decrypted_level: EncryptionLevel,
        ecn_counts: Option<&EcnCounts>,
    ) -> AckResult {
        let prior_bytes_in_flight = self.unacked.bytes_in_flight.get();
        let acked_packet_number_space = get_packet_number_space(ack_decrypted_level);
        self.acked.borrow_mut().reverse();
        let num_acked = self.acked.borrow().len();
        for i in 0..num_acked {
            let mut acked_packet = self.acked.borrow()[i];
            let (state, level, largest_acked, in_flight, bytes) = {
                let info = self.unacked.get_transmission_info(acked_packet.number);
                (info.state, info.level, info.largest_acked, info.in_flight, info.bytes)
            };
            if !is_ackable(state) {
                if state == SentPacketState::PacketAcked {
                    continue;
                }
                if state == SentPacketState::NeverSent {
                    return AckResult::UnsentPacketsAcked;
                }
                return AckResult::UnackablePacketsAcked;
            }
            let packet_number_space = get_packet_number_space(level);
            if acked_packet_number_space != packet_number_space {
                return AckResult::PacketsAckedInWrongPacketNumberSpace;
            }
            self.last_ack_frame.borrow_mut().packets.add(acked_packet.number);
            match level {
                EncryptionLevel::Handshake => self.handshake_acked.set(true),
                EncryptionLevel::EarlyData => self.zero_rtt_acked.set(true),
                EncryptionLevel::Application => self.one_rtt_acked.set(true),
                _ => {}
            }

            let mut largest = self.largest_packet_peer_knows_is_acked.get();
            update_max_packet_number(&mut largest, largest_acked);
            self.largest_packet_peer_knows_is_acked.set(largest);
            let mut largest_per_space = self.largest_packets_peer_knows_is_acked.get();
            update_max_packet_number(&mut largest_per_space[packet_number_space.idx()], largest_acked);
            self.largest_packets_peer_knows_is_acked.set(largest_per_space);
            if in_flight {
                acked_packet.bytes = bytes;
            } else {
                acked_packet.spurious_loss = state == SentPacketState::PacketLost;
                self.largest_newly_acked.set(acked_packet.number);
            }
            self.acked.borrow_mut()[i] = acked_packet;
            self.unacked.maybe_update_largest_acked_of_packet_number_space(packet_number_space, acked_packet.number);
            let ack_delay_time = self.last_ack_frame.borrow().ack_delay_time;
            self.mark_packet_handled(
                acked_packet.number,
                ack_receive_time,
                ack_delay_time,
                acked_packet.receive_timestamp,
            );
        }
        // TcpCubicSenderBytes declines ECT0 and ECT1, so ECN feedback is
        // retained in the ACK frame without feeding it to the sender.
        self.last_ack_frame.borrow_mut().ecn_counters = ecn_counts.copied();
        let acked_new_packet = !self.acked.borrow().is_empty();
        self.post_process_newly_acked_packets(ack_receive_time, self.rtt_updated.get(), prior_bytes_in_flight);
        if acked_new_packet {
            return AckResult::PacketsNewlyAcked;
        }
        AckResult::NoPacketsNewlyAcked
    }

    /// SetInitialRtt with trusted=false, as in SetFromConfig for kIRTT.
    pub(super) fn set_initial_rtt(&self, rtt: TimeDelta) {
        const MIN_UNTRUSTED_INITIAL_RTT: TimeDelta = TimeDelta::from_milliseconds(10);
        const MAX_INITIAL_RTT: TimeDelta = TimeDelta::from_seconds(1);
        self.rtt.borrow_mut().set_initial_rtt(max_delta(MIN_UNTRUSTED_INITIAL_RTT, min_delta(MAX_INITIAL_RTT, rtt)));
    }

    pub(super) fn get_largest_acked_packet(&self, level: EncryptionLevel) -> u64 {
        self.unacked.get_largest_acked_of_packet_number_space(get_packet_number_space(level))
    }

    pub(super) fn least_packet_awaited_by_peer(&self, level: EncryptionLevel) -> u64 {
        let largest_acked = self.get_largest_acked_packet(level);
        if largest_acked == NO_PACKET_NUMBER {
            return FIRST_SENDING_PACKET_NUMBER;
        }
        let mut least_awaited = largest_acked + 1;
        let least_unacked = self.unacked.least.get();
        if least_unacked != NO_PACKET_NUMBER && least_unacked < least_awaited {
            least_awaited = least_unacked;
        }
        least_awaited
    }

    pub(super) fn get_largest_packet_peer_knows_is_acked(&self, level: EncryptionLevel) -> u64 {
        self.largest_packets_peer_knows_is_acked.get()[get_packet_number_space(level).idx()]
    }

    pub(super) fn get_n_consecutive_retransmission_timeout_delay(&self, mut num_timeouts: usize) -> TimeDelta {
        let mut total_delay = TimeDelta::ZERO;
        let rtt = self.rtt.borrow();
        let srtt = rtt.smoothed_or_initial_rtt();
        let num_tlps = num_timeouts.min(DEFAULT_MAX_TAIL_LOSS_PROBES);
        num_timeouts -= num_tlps;
        if num_tlps > 0 {
            let mut min_probe = MIN_TAIL_LOSS_PROBE_TIMEOUT;
            if !self.unacked.has_multiple_in_flight_packets() {
                min_probe = scale_delta(srtt, 1.5) + MIN_RETRANSMISSION_TIME / 2;
            }
            let tlp_delay = max_delta(srtt * 2, min_probe);
            total_delay = total_delay + tlp_delay * num_tlps as i64;
        }
        if num_timeouts == 0 {
            return total_delay;
        }

        let mut retransmission_delay = DEFAULT_RETRANSMISSION_TIME;
        if !rtt.smoothed.is_zero() {
            retransmission_delay = max_delta(srtt + rtt.mean_deviation * 4, MIN_RETRANSMISSION_TIME);
        }
        total_delay + retransmission_delay * ((1i64 << num_timeouts) - 1)
    }

    pub(super) fn peer_completed_address_validation(&self) -> bool {
        self.handshake_finished.get() || self.handshake_acked.get()
    }

    pub(super) fn is_less_than_three_ptos(&self, timeout: TimeDelta) -> bool {
        timeout < self.pto_delay() * 3
    }

    pub(super) fn pto_delay(&self) -> TimeDelta {
        self.probe_timeout_delay(PacketNumberSpace::ApplicationData)
    }

    pub(super) fn on_application_limited(&self) {
        // TcpCubicSenderBytes::OnApplicationLimited is empty.
        self.pacing.borrow_mut().on_application_limited();
    }
}
