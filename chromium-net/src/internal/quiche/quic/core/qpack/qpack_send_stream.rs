// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_send_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;
use crate::internal::quiche::common::DataWriter;

/// `Flusher` ends the packet flush scope when dropped, in place of Go's
/// returned function.
pub trait StreamWriter {
    type Error;
    type Flusher;
    fn write_or_buffer_data(&self, data: &[u8], fin: bool) -> Result<(), Self::Error>;
    fn buffered_data_bytes(&self) -> u64;
    fn scoped_packet_flusher(&self) -> Self::Flusher;
}

/// SendStream writes the stream type only with the first instruction.
pub struct SendStream<W: StreamWriter + ?Sized> {
    writer: Rc<W>,
    http3_stream_type: u64,
    stream_type_sent: Cell<bool>,
    pub err: RefCell<Option<W::Error>>,
}

impl<W: StreamWriter + ?Sized> SendStream<W> {
    pub fn new(writer: Rc<W>, stream_type: u64) -> SendStream<W> {
        SendStream {
            writer,
            http3_stream_type: stream_type,
            stream_type_sent: Cell::new(false),
            err: RefCell::new(None),
        }
    }

    pub(super) fn maybe_send_stream_type(&self) {
        if !self.stream_type_sent.get() {
            let mut stream_type = [0u8; 8];
            let mut writer = DataWriter::new(&mut stream_type);
            writer.write_var_int62(self.http3_stream_type);
            self.write_or_buffer_data(writer.data(), false);
            self.stream_type_sent.set(true);
        }
    }

    /// core::Stream returns errors directly. Retain the first one for the owner
    /// of the packet flush, suppressing further writes on the closed stream.
    fn write_or_buffer_data(&self, data: &[u8], fin: bool) {
        if self.err.borrow().is_some() {
            return;
        }
        if let Err(err) = self.writer.write_or_buffer_data(data, fin) {
            self.err.replace(Some(err));
        }
    }
}

impl<W: StreamWriter + ?Sized> StreamSenderDelegate for SendStream<W> {
    fn write_stream_data(&self, data: &[u8]) {
        let _flush = self.writer.scoped_packet_flusher();
        self.maybe_send_stream_type();
        self.write_or_buffer_data(data, false);
    }

    fn num_bytes_buffered(&self) -> u64 {
        self.writer.buffered_data_bytes()
    }
}
