// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;

impl QuicFramer {
    pub(super) fn install_decrypter(&self, level: EncryptionLevel, decrypter: Rc<PacketCrypter>) {
        *self.decrypter[level.idx()].borrow_mut() = Some(decrypter);
    }

    pub(super) fn remove_decrypter(&self, level: EncryptionLevel) {
        *self.decrypter[level.idx()].borrow_mut() = None;
    }

    pub(super) fn get_one_rtt_encrypter_confidentiality_limit(&self) -> u64 {
        self.encrypter(EncryptionLevel::Application).map_or(0, |encrypter| encrypter.confidentiality_limit())
    }

    pub(super) fn set_key_update_support_for_connection(&self, enabled: bool) {
        self.support_key_update_for_connection.set(enabled);
    }

    pub(super) fn discard_previous_one_rtt_keys(&self) {
        *self.previous_decrypter.borrow_mut() = None;
    }

    /// The client forwards KeyUpdateReason only to diagnostics and metrics.
    pub(super) fn do_key_update(&self) -> bool {
        let Some(visitor) = self.visitor() else { return false };
        if self.next_decrypter.borrow().is_none() {
            let next = visitor.advance_keys_and_create_current_one_rtt_decrypter();
            *self.next_decrypter.borrow_mut() = next;
        }
        let next_encrypter = visitor.create_current_one_rtt_encrypter();
        if self.next_decrypter.borrow().is_none() || next_encrypter.is_none() {
            return false;
        }

        let application = EncryptionLevel::Application.idx();
        self.key_update_performed.set(true);
        self.current_key_phase_bit.set(!self.current_key_phase_bit.get());
        self.current_key_phase_first_received_packet_number.set(NO_PACKET_NUMBER);
        let next_decrypter = self.next_decrypter.take();
        *self.previous_decrypter.borrow_mut() = self.decrypter[application].replace(next_decrypter);
        *self.encrypter[application].borrow_mut() = next_encrypter;
        visitor.on_key_update();
        true
    }

    pub(super) fn set_encrypter(&self, level: EncryptionLevel, encrypter: Rc<PacketCrypter>) {
        *self.encrypter[level.idx()].borrow_mut() = Some(encrypter);
    }

    pub(super) fn remove_encrypter(&self, level: EncryptionLevel) {
        *self.encrypter[level.idx()].borrow_mut() = None;
    }

    /// None indicates authentication failure. Some is the length of the
    /// plaintext in `decrypted_buffer`. A successfully authenticated empty
    /// payload still goes to the frame parser.
    pub(super) fn decrypt_payload(
        &self,
        encrypted: &[u8],
        associated_data: &[u8],
        header: &PacketHeader,
        decrypted_buffer: &mut [u8],
        visitor: &dyn QuicFramerConnection,
    ) -> Result<Option<usize>, QuicError> {
        let (mut key_phase_parsed, mut key_phase, mut attempt_key_update) = (false, false, false);
        if header.form == PacketHeaderFormat::GoogleQuicQ043Packet {
            return Ok(None);
        }
        let level = header.get_encryption_level();
        if !encryption_level_is_valid(level) {
            return Ok(None);
        }
        let Some(mut decrypter) = self.decrypter(level) else {
            return Ok(None);
        };

        let first_received = &self.current_key_phase_first_received_packet_number;
        if self.support_key_update_for_connection.get() && header.form == PacketHeaderFormat::IetfShortHeaderPacket {
            key_phase = header.type_byte & FLAG_KEY_PHASE_BIT != 0;
            key_phase_parsed = true;
            if key_phase != self.current_key_phase_bit.get() {
                if (first_received.get() != NO_PACKET_NUMBER && header.packet_number > first_received.get())
                    || (first_received.get() == NO_PACKET_NUMBER && !self.key_update_performed.get())
                {
                    if self.next_decrypter.borrow().is_none() {
                        let next = visitor.advance_keys_and_create_current_one_rtt_decrypter();
                        *self.next_decrypter.borrow_mut() = next;
                    }
                    let Some(next) = self.next_decrypter.borrow().clone() else {
                        return visitor.connection_error().map_or(Ok(None), Err);
                    };
                    attempt_key_update = true;
                    self.potential_peer_key_update_attempt_count.add(1);
                    decrypter = next;
                } else {
                    match self.previous_decrypter.borrow().clone() {
                        Some(previous) => decrypter = previous,
                        None => return Ok(None),
                    }
                }
            }
        }

        let decrypted = decrypter.decrypt_packet(header.packet_number, associated_data, encrypted, decrypted_buffer);
        let Some(decrypted_length) = decrypted else {
            return Ok(None);
        };
        visitor.on_decrypted_packet(level);
        if level == EncryptionLevel::EarlyData
            && first_received.get() != NO_PACKET_NUMBER
            && header.packet_number > first_received.get()
        {
            self.set_detailed_error(format!(
                "Decrypted a 0-RTT packet with a packet number {} which is higher than a 1-RTT packet number {}",
                header.packet_number,
                first_received.get()
            ));
            self.raise_error(Q_INVALID_0RTT_PACKET_NUMBER_OUT_OF_ORDER)?;
            return Ok(None);
        }
        self.potential_peer_key_update_attempt_count.set(0);
        if attempt_key_update && !self.do_key_update() {
            self.set_detailed_error("Key update failed due to internal error");
            self.raise_error(Q_INTERNAL_ERROR)?;
            return Ok(None);
        }
        if key_phase_parsed
            && first_received.get() == NO_PACKET_NUMBER
            && key_phase == self.current_key_phase_bit.get()
        {
            first_received.set(header.packet_number);
            visitor.on_decrypted_first_packet_in_key_phase();
        }
        Ok(Some(decrypted_length))
    }
}
