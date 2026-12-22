// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/quic_send_control_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::io::Read;
use std::rc::Rc;

use super::super::{serialize_priority_field_value, HttpStreamPriority, QuicError};
use super::*;
use crate::internal::quiche::common::DataWriter;

/// crypto/rand.Reader in Go.
pub type RandomSource = Box<dyn Read>;

/// The stream type, SETTINGS and GREASE are distinct stream writes in
/// one scoped flush, nested if the first call is a priority update.
pub struct SendControlStream {
    pub(super) writer: Rc<CriticalStreamWriter>,
    settings_sent: Cell<bool>,
    pub(super) settings: SettingsFrame,
    random: RefCell<Option<RandomSource>>,
}

fn read_random(random: &mut dyn Read) -> Result<u32, QuicError> {
    random_uint32(random).map_err(|_| QuicError::UnexpectedEof)
}

impl SendControlStream {
    pub fn new(
        writer: Rc<CriticalStreamWriter>,
        settings: &SettingsFrame,
        random: Option<RandomSource>,
    ) -> SendControlStream {
        SendControlStream {
            writer,
            settings_sent: Cell::new(false),
            settings: settings.clone(),
            random: RefCell::new(random),
        }
    }

    pub fn maybe_send_settings_frame(&self) -> Result<(), QuicError> {
        if self.settings_sent.get() {
            return Ok(());
        }
        let _flush = self.writer.scoped_packet_flusher();
        let mut data = [0u8; 8];
        let mut writer = DataWriter::new(&mut data);
        writer.write_var_int62(CONTROL_STREAM);
        self.writer.write_or_buffer_data(writer.data(), false)?;
        let mut settings = self.settings.clone();
        // The client passes its random source. Tests use None for the disabled
        // quic_enable_http3_grease_randomness configuration.
        match self.random.borrow_mut().as_deref_mut() {
            None => {
                settings.insert(0x40, 20);
            }
            Some(random) => {
                let setting_id = 0x1f * read_random(random)? as u64 + 0x21;
                settings.insert(setting_id, read_random(random)? as u64);
            }
        }
        let settings_frame = serialize_settings_frame(&settings);
        self.writer.write_or_buffer_data(&settings_frame, false)?;
        self.settings_sent.set(true);
        let grease = match self.random.borrow_mut().as_deref_mut() {
            None => serialize_greasing_frame(None),
            Some(random) => serialize_greasing_frame(Some(random)),
        }
        .map_err(|_| QuicError::UnexpectedEof)?;
        self.writer.write_or_buffer_data(&grease, false)
    }

    pub fn write_priority_update(&self, stream_id: u32, priority: HttpStreamPriority) -> Result<(), QuicError> {
        let _flush = self.writer.scoped_packet_flusher();
        self.maybe_send_settings_frame()?;
        let priority_update_frame = PriorityUpdateFrame {
            prioritized_element_id: stream_id as u64,
            priority_field_value: serialize_priority_field_value(priority),
        };
        let frame = serialize_priority_update_frame(&priority_update_frame);
        self.writer.write_or_buffer_data(&frame, false)
    }

    pub fn send_go_away(&self, id: u32) -> Result<(), QuicError> {
        let _flush = self.writer.scoped_packet_flusher();
        self.maybe_send_settings_frame()?;
        self.writer.write_or_buffer_data(&serialize_go_away_frame(GoAwayFrame { id: id as u64 }), false)
    }
}
