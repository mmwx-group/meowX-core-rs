// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_unacked_packet_map.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, Ref, RefCell, RefMut};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};
use crate::internal::quiche::common::QuicheCircularDeque;

/// A sent STREAM/CRYPTO frame holds its length, not its data. The owning
/// send buffer provides the bytes for a retransmission, just as it does for
/// QuicStreamFrame and QuicCryptoFrame in the original implementation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FrameRecord {
    pub(super) typ: u64,
    pub(super) id: u32,
    pub(super) offset: u64,
    pub(super) length: u64,
    pub(super) control_id: u32,
    pub(super) fin: bool,
}

pub(super) trait SessionNotifier {
    fn on_frame_acked(
        &self,
        level: EncryptionLevel,
        frame: FrameRecord,
        ack_delay: TimeDelta,
        receive_timestamp: TimeTicks,
        is_retransmission: bool,
    ) -> bool;
    fn on_frame_lost(&self, level: EncryptionLevel, frame: FrameRecord);
    fn retransmit_frames(
        &self,
        level: EncryptionLevel,
        frames: &[FrameRecord],
        typ: TransmissionType,
        now: TimeTicks,
    ) -> bool;
    fn is_frame_outstanding(&self, level: EncryptionLevel, frame: FrameRecord) -> bool;
}

/// QuicPacketLength is a u16 in this version of QUICHE.
pub(super) fn will_stream_frame_length_sum_wrap_around(lhs: u64, rhs: u64) -> bool {
    0xffff - lhs < rhs
}

/// The notifier can send packets from inside a callback, which adds entries
/// here. So the map is used through a shared reference, no borrow of `packets`
/// is held across a notification that can send, and a packet is named by its
/// number instead of a TransmissionInfo pointer.
pub(super) struct UnackedPacketMap {
    pub(super) largest_sent: Cell<u64>,
    pub(super) largest_sent_retransmittable: Cell<[u64; SPACE_COUNT]>,
    pub(super) largest_sent_largest_acked: Cell<u64>,
    pub(super) largest_acked: Cell<u64>,
    pub(super) acked_per_space: Cell<[u64; SPACE_COUNT]>,
    pub(super) packets: RefCell<QuicheCircularDeque<TransmissionInfo>>,
    pub(super) least: Cell<u64>,
    pub(super) bytes_in_flight: Cell<u64>,
    pub(super) in_flight_per_space: Cell<[u64; SPACE_COUNT]>,
    pub(super) packets_in_flight: Cell<u64>,
    pub(super) last_in_flight_packet_sent_time: Cell<TimeTicks>,
    pub(super) last_in_flight: Cell<[TimeTicks; SPACE_COUNT]>,
    pub(super) last_crypto_packet_sent_time: Cell<TimeTicks>,
    pub(super) aggregated_stream_frame: Cell<FrameRecord>,
    pub(super) aggregated_stream_level: Cell<EncryptionLevel>,
    pub(super) session_notifier: RefCell<Option<Weak<dyn SessionNotifier>>>,
}

fn update_at<T: Copy, const N: usize>(cell: &Cell<[T; N]>, index: usize, f: impl FnOnce(&mut T)) {
    let mut values = cell.get();
    f(&mut values[index]);
    cell.set(values);
}

impl UnackedPacketMap {
    pub(super) fn new() -> UnackedPacketMap {
        UnackedPacketMap {
            largest_sent: Cell::new(NO_PACKET_NUMBER),
            largest_acked: Cell::new(NO_PACKET_NUMBER),
            largest_sent_largest_acked: Cell::new(NO_PACKET_NUMBER),
            least: Cell::new(FIRST_SENDING_PACKET_NUMBER),
            aggregated_stream_frame: Cell::new(FrameRecord {
                typ: F_STREAM,
                id: MAX_QUIC_STREAM_ID,
                ..Default::default()
            }),
            acked_per_space: Cell::new([NO_PACKET_NUMBER; SPACE_COUNT]),
            largest_sent_retransmittable: Cell::new([NO_PACKET_NUMBER; SPACE_COUNT]),
            packets: RefCell::default(),
            bytes_in_flight: Cell::default(),
            in_flight_per_space: Cell::default(),
            packets_in_flight: Cell::default(),
            last_in_flight_packet_sent_time: Cell::default(),
            last_in_flight: Cell::default(),
            last_crypto_packet_sent_time: Cell::default(),
            aggregated_stream_level: Cell::default(),
            session_notifier: RefCell::default(),
        }
    }

    /// Replaces the map of a closed connection.
    pub(super) fn discard(&self) {
        let UnackedPacketMap {
            largest_sent,
            largest_sent_retransmittable,
            largest_sent_largest_acked,
            largest_acked,
            acked_per_space,
            packets,
            least,
            bytes_in_flight,
            in_flight_per_space,
            packets_in_flight,
            last_in_flight_packet_sent_time,
            last_in_flight,
            last_crypto_packet_sent_time,
            aggregated_stream_frame,
            aggregated_stream_level,
            session_notifier,
        } = UnackedPacketMap::new();
        self.largest_sent.swap(&largest_sent);
        self.largest_sent_retransmittable.swap(&largest_sent_retransmittable);
        self.largest_sent_largest_acked.swap(&largest_sent_largest_acked);
        self.largest_acked.swap(&largest_acked);
        self.acked_per_space.swap(&acked_per_space);
        self.packets.swap(&packets);
        self.least.swap(&least);
        self.bytes_in_flight.swap(&bytes_in_flight);
        self.in_flight_per_space.swap(&in_flight_per_space);
        self.packets_in_flight.swap(&packets_in_flight);
        self.last_in_flight_packet_sent_time.swap(&last_in_flight_packet_sent_time);
        self.last_in_flight.swap(&last_in_flight);
        self.last_crypto_packet_sent_time.swap(&last_crypto_packet_sent_time);
        self.aggregated_stream_frame.swap(&aggregated_stream_frame);
        self.aggregated_stream_level.swap(&aggregated_stream_level);
        self.session_notifier.swap(&session_notifier);
    }

    fn notifier(&self) -> Option<Rc<dyn SessionNotifier>> {
        self.session_notifier.borrow().as_ref()?.upgrade()
    }

    pub(super) fn add_sent_packet(
        &self,
        packet: &mut SerializedPacket,
        sent_time: TimeTicks,
        set_in_flight: bool,
        measure_rtt: bool,
    ) {
        let packet_number = packet.packet_number;
        let bytes_sent = packet.encrypted_length as u16;
        let mut packets = self.packets.borrow_mut();
        while self.least.get() + (packets.size() as u64) < packet_number {
            packets.push_back(TransmissionInfo { state: SentPacketState::NeverSent, ..Default::default() });
        }

        let has_crypto_handshake = packet.has_crypto_handshake;
        let mut info = TransmissionInfo::new(
            packet.encryption_level,
            packet.transmission_type,
            sent_time,
            bytes_sent,
            has_crypto_handshake,
            packet.has_ack_frequency,
        );
        info.largest_acked = packet.largest_acked;
        let mut largest_sent_largest_acked = self.largest_sent_largest_acked.get();
        update_max_packet_number(&mut largest_sent_largest_acked, packet.largest_acked);
        self.largest_sent_largest_acked.set(largest_sent_largest_acked);
        if !measure_rtt {
            info.state = SentPacketState::NotContributingRTT;
        }
        self.largest_sent.set(packet_number);
        if set_in_flight {
            let packet_number_space = get_packet_number_space(info.level).idx();
            self.bytes_in_flight.add(bytes_sent as u64);
            update_at(&self.in_flight_per_space, packet_number_space, |v| *v += bytes_sent as u64);
            self.packets_in_flight.add(1);
            info.in_flight = true;
            update_at(&self.largest_sent_retransmittable, packet_number_space, |v| *v = packet_number);
            self.last_in_flight_packet_sent_time.set(sent_time);
            update_at(&self.last_in_flight, packet_number_space, |v| *v = sent_time);
        }
        if has_crypto_handshake {
            self.last_crypto_packet_sent_time.set(sent_time);
        }
        info.frames = std::mem::take(&mut packet.retransmittable_frames);
        packets.push_back(info);
    }

    pub(super) fn remove_obsolete_packets(&self) {
        let mut packets = self.packets.borrow_mut();
        while !packets.empty() {
            if !self.is_packet_useless(self.least.get(), packets.front()) {
                break;
            }
            packets.pop_front();
            self.least.add(1);
        }
    }

    pub(super) fn has_retransmittable_frames(&self, info: &TransmissionInfo) -> bool {
        if !is_ackable(info.state) || info.frames.is_empty() {
            return false;
        }
        let Some(notifier) = self.notifier() else {
            return false;
        };
        info.frames.iter().any(|&frame| notifier.is_frame_outstanding(info.level, frame))
    }

    pub(super) fn remove_retransmittability(&self, packet_number: u64) {
        let mut info = self.get_transmission_info_mut(packet_number);
        info.frames = Vec::new();
        info.first_sent_after_loss = NO_PACKET_NUMBER;
    }

    pub(super) fn increase_largest_acked(&self, largest_acked: u64) {
        self.largest_acked.set(largest_acked);
    }

    pub(super) fn maybe_update_largest_acked_of_packet_number_space(
        &self,
        space: PacketNumberSpace,
        packet_number: u64,
    ) {
        update_at(&self.acked_per_space, space.idx(), |v| update_max_packet_number(v, packet_number));
    }

    pub(super) fn is_packet_useful_for_measuring_rtt(&self, packet_number: u64, info: &TransmissionInfo) -> bool {
        is_ackable(info.state)
            && (self.largest_acked.get() == NO_PACKET_NUMBER || packet_number > self.largest_acked.get())
            && info.state != SentPacketState::NotContributingRTT
    }

    pub(super) fn is_packet_useful_for_congestion_control(&self, info: &TransmissionInfo) -> bool {
        info.in_flight
    }

    pub(super) fn is_packet_useful_for_retransmittable_data(&self, info: &TransmissionInfo) -> bool {
        info.first_sent_after_loss != NO_PACKET_NUMBER
            && (self.largest_acked.get() == NO_PACKET_NUMBER || info.first_sent_after_loss > self.largest_acked.get())
    }

    pub(super) fn is_packet_useless(&self, packet_number: u64, info: &TransmissionInfo) -> bool {
        !self.is_packet_useful_for_measuring_rtt(packet_number, info)
            && !self.is_packet_useful_for_congestion_control(info)
            && !self.is_packet_useful_for_retransmittable_data(info)
    }

    pub(super) fn is_unacked(&self, packet_number: u64) -> bool {
        if packet_number < self.least.get()
            || packet_number >= self.least.get() + self.packets.borrow().size() as u64
        {
            return false;
        }
        !self.is_packet_useless(packet_number, &self.get_transmission_info(packet_number))
    }

    pub(super) fn remove_from_in_flight(&self, packet_number: u64) {
        let mut info = self.get_transmission_info_mut(packet_number);
        if info.in_flight {
            self.bytes_in_flight.sub(info.bytes as u64);
            self.packets_in_flight.sub(1);
            let space = get_packet_number_space(info.level).idx();
            update_at(&self.in_flight_per_space, space, |v| *v = v.saturating_sub(info.bytes as u64));
            if self.in_flight_per_space.get()[space] == 0 {
                update_at(&self.last_in_flight, space, |v| *v = TimeTicks::default());
            }
            info.in_flight = false;
        }
    }

    pub(super) fn neuter_unencrypted_packets(&self) {
        self.neuter_packets(|info| info.level == EncryptionLevel::Initial);
    }

    pub(super) fn neuter_handshake_packets(&self) {
        self.neuter_packets(|info| get_packet_number_space(info.level) == PacketNumberSpace::HandshakeData);
    }

    /// The loop shared by NeuterUnencryptedPackets and NeuterHandshakePackets.
    fn neuter_packets(&self, matches: impl Fn(&TransmissionInfo) -> bool) {
        let mut i = 0;
        while i < self.packets.borrow().size() {
            let packet_number = self.least.get() + i as u64;
            let neuter = {
                let info = self.get_transmission_info(packet_number);
                !info.frames.is_empty() && matches(&info)
            };
            if neuter {
                self.remove_from_in_flight(packet_number);
                self.get_transmission_info_mut(packet_number).state = SentPacketState::Neutered;
                self.notify_frames_acked(packet_number, TimeDelta::ZERO, TimeTicks::default());
            }
            i += 1;
        }
    }

    pub(super) fn has_in_flight_packets(&self) -> bool {
        self.bytes_in_flight.get() > 0
    }

    pub(super) fn get_transmission_info(&self, packet_number: u64) -> Ref<'_, TransmissionInfo> {
        Ref::map(self.packets.borrow(), |p| p.at((packet_number - self.least.get()) as usize))
    }

    pub(super) fn get_transmission_info_mut(&self, packet_number: u64) -> RefMut<'_, TransmissionInfo> {
        RefMut::map(self.packets.borrow_mut(), |p| p.at_mut((packet_number - self.least.get()) as usize))
    }

    pub(super) fn has_multiple_in_flight_packets(&self) -> bool {
        if self.bytes_in_flight.get() > DEFAULT_TCP_MSS {
            return true;
        }
        let packets = self.packets.borrow();
        let mut num_in_flight = 0;
        for i in (0..packets.size()).rev() {
            if packets.at(i).in_flight {
                num_in_flight += 1;
            }
            if num_in_flight > 1 {
                return true;
            }
        }
        false
    }

    pub(super) fn set_session_notifier(&self, notifier: Weak<dyn SessionNotifier>) {
        *self.session_notifier.borrow_mut() = Some(notifier);
    }

    pub(super) fn notify_frames_acked(
        &self,
        packet_number: u64,
        ack_delay: TimeDelta,
        receive_timestamp: TimeTicks,
    ) -> bool {
        let Some(notifier) = self.notifier() else {
            return false;
        };
        let mut new_data_acked = false;
        // Retain the immutable frame records independently of the deque. A
        // callback can send a new packet and relocate the transmission entry.
        let (frames, level, is_retransmission) = {
            let info = self.get_transmission_info(packet_number);
            (info.frames.clone(), info.level, info.transmission_type != TransmissionType::NotRetransmission)
        };
        for frame in frames {
            if notifier.on_frame_acked(level, frame, ack_delay, receive_timestamp, is_retransmission) {
                new_data_acked = true;
            }
        }
        new_data_acked
    }

    pub(super) fn notify_frames_lost(&self, packet_number: u64, _: TransmissionType) {
        let (frames, level) = self.frames_and_level(packet_number);
        if frames.is_empty() {
            return;
        }
        let notifier = self.notifier().expect("session notifier");
        for frame in frames {
            notifier.on_frame_lost(level, frame);
        }
    }

    pub(super) fn retransmit_frames(&self, packet_number: u64, typ: TransmissionType, now: TimeTicks) -> bool {
        let (frames, level) = self.frames_and_level(packet_number);
        self.notifier().expect("session notifier").retransmit_frames(level, &frames, typ, now)
    }

    fn frames_and_level(&self, packet_number: u64) -> (Vec<FrameRecord>, EncryptionLevel) {
        let info = self.get_transmission_info(packet_number);
        (info.frames.clone(), info.level)
    }

    pub(super) fn maybe_aggregate_acked_stream_frame(
        &self,
        packet_number: u64,
        ack_delay: TimeDelta,
        receive_timestamp: TimeTicks,
    ) {
        let Some(notifier) = self.notifier() else {
            return;
        };
        let (frames, level) = self.frames_and_level(packet_number);
        for frame in frames {
            let mut aggregate = self.aggregated_stream_frame.get();
            let can_aggregate = frame.typ == F_STREAM
                && frame.id == aggregate.id
                && frame.offset == aggregate.offset + aggregate.length
                && !will_stream_frame_length_sum_wrap_around(aggregate.length, frame.length);
            if can_aggregate {
                aggregate.length += frame.length;
                aggregate.fin = frame.fin;
                self.aggregated_stream_frame.set(aggregate);
                if aggregate.fin {
                    self.notify_aggregated_stream_frame_acked(ack_delay);
                }
                continue;
            }
            self.notify_aggregated_stream_frame_acked(ack_delay);
            if frame.typ != F_STREAM || frame.fin {
                notifier.on_frame_acked(level, frame, ack_delay, receive_timestamp, false);
                continue;
            }
            self.aggregated_stream_level.set(level);
            aggregate = self.aggregated_stream_frame.get();
            aggregate.id = frame.id;
            aggregate.offset = frame.offset;
            aggregate.length = frame.length;
            aggregate.fin = frame.fin;
            self.aggregated_stream_frame.set(aggregate);
        }
    }

    pub(super) fn notify_aggregated_stream_frame_acked(&self, ack_delay: TimeDelta) {
        if self.aggregated_stream_frame.get().id == MAX_QUIC_STREAM_ID {
            return;
        }
        let Some(notifier) = self.notifier() else {
            return;
        };
        notifier.on_frame_acked(
            self.aggregated_stream_level.get(),
            self.aggregated_stream_frame.get(),
            ack_delay,
            TimeTicks::default(),
            false,
        );
        self.aggregated_stream_frame
            .set(FrameRecord { id: MAX_QUIC_STREAM_ID, ..self.aggregated_stream_frame.get() });
    }

    pub(super) fn get_packet_number_space(&self, packet_number: u64) -> PacketNumberSpace {
        get_packet_number_space(self.get_transmission_info(packet_number).level)
    }

    pub(super) fn get_largest_acked_of_packet_number_space(&self, space: PacketNumberSpace) -> u64 {
        if space >= PacketNumberSpace::SpaceCount {
            return NO_PACKET_NUMBER;
        }
        self.acked_per_space.get()[space.idx()]
    }

    pub(super) fn get_last_in_flight_packet_sent_time(&self, space: PacketNumberSpace) -> TimeTicks {
        if space >= PacketNumberSpace::SpaceCount {
            return TimeTicks::default();
        }
        self.last_in_flight.get()[space.idx()]
    }

    pub(super) fn get_largest_sent_retransmittable_of_packet_number_space(&self, space: PacketNumberSpace) -> u64 {
        if space >= PacketNumberSpace::SpaceCount {
            return NO_PACKET_NUMBER;
        }
        self.largest_sent_retransmittable.get()[space.idx()]
    }

    /// Returns the packet's number, where Go returns its TransmissionInfo.
    pub(super) fn get_first_in_flight_transmission_info_of_space(&self, space: PacketNumberSpace) -> Option<u64> {
        let packets = self.packets.borrow();
        (0..packets.size())
            .find(|&i| {
                let info = packets.at(i);
                info.in_flight && get_packet_number_space(info.level) == space
            })
            .map(|i| self.least.get() + i as u64)
    }
}
