// Copyright 2023 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/naive_padding_socket.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492 internal/net/tools/naive/naive_padding_socket.go).

use std::cell::{Cell, RefCell};
use std::io::Read;
use std::rc::Rc;

use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;
use netbase::{CompletionOnceCallback, DrainableIOBuffer, IOBuffer, StreamSocket, ERR_FAILED, ERR_IO_PENDING};

pub(super) const MAX_BUFFER_SIZE: usize = 64 * 1024;
pub(super) const FIRST_PADDINGS: i32 = 8;

/// A transport must make progress within the buffer it was given.
pub(super) fn write_result(size: i32, rv: i32) -> i32 {
    if rv == 0 || rv > size {
        return ERR_FAILED;
    }
    rv
}

/// NaiveConnection has one reader and one writer. Their framer state is
/// independent. Keep the raw transport private so write cannot bypass padding.
pub(super) struct PaddingSocket {
    pub(super) transport_socket: Rc<dyn StreamSocket>,
    read_callback: RefCell<Option<CompletionOnceCallback>>,
    write_callback: RefCell<Option<CompletionOnceCallback>>,
    write_size: Cell<i32>,
    padding_type: PaddingType,
    direction: Direction,

    read_user_buf: RefCell<Option<IOBuffer>>,
    write_user_payload_len: Cell<usize>,
    write_buf: RefCell<Option<DrainableIOBuffer>>,

    pub(super) framer: RefCell<PaddingFramer>,
    pub(super) entropy: RefCell<Option<Box<dyn Read>>>,
}

impl PaddingSocket {
    pub(super) fn new(
        transport_socket: Rc<dyn StreamSocket>,
        padding_type: PaddingType,
        direction: Direction,
    ) -> Rc<PaddingSocket> {
        Rc::new(PaddingSocket {
            transport_socket,
            read_callback: RefCell::new(None),
            write_callback: RefCell::new(None),
            write_size: Cell::new(0),
            padding_type,
            direction,
            read_user_buf: RefCell::new(None),
            write_user_payload_len: Cell::new(0),
            write_buf: RefCell::new(None),
            framer: RefCell::new(PaddingFramer::new(FIRST_PADDINGS)),
            entropy: RefCell::new(None),
        })
    }

    pub(super) fn cancel_pending_io(&self) {
        let callbacks = (self.read_callback.take(), self.write_callback.take());
        self.read_user_buf.take();
        self.write_buf.take();
        drop(callbacks);
    }

    pub(super) fn read(self: &Rc<Self>, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if buf.is_empty() {
            return 0;
        }
        match self.padding_type {
            PaddingType::None => self.read_no_padding(buf, callback),
            PaddingType::Variant1 => {
                if self.framer.borrow().num_read_frames < FIRST_PADDINGS {
                    return self.read_padding_v1(buf, callback);
                }
                self.read_no_padding(buf, callback)
            }
        }
    }

    fn read_no_padding(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.transport_socket.read_async(buf, callback)
    }

    fn read_padding_v1(self: &Rc<Self>, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        let buf_len = buf.len().min(MAX_BUFFER_SIZE);
        *self.read_user_buf.borrow_mut() = Some(buf.slice(..buf_len));
        let rv = self.read_padding_v1_payload();
        if rv == ERR_IO_PENDING {
            *self.read_callback.borrow_mut() = Some(callback);
            return rv;
        }
        self.read_user_buf.take();
        rv
    }

    fn on_read_padding_v1_complete(self: &Rc<Self>, mut rv: i32) {
        if self.read_callback.borrow().is_none() {
            return;
        }
        if rv > 0 {
            rv = self.decode_user_buf(rv);
            if rv == 0 {
                rv = self.read_padding_v1_payload();
                if rv == ERR_IO_PENDING {
                    return;
                }
            }
        }
        self.read_user_buf.take();
        let callback = self.read_callback.take();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    /// Decodes the first rv bytes of the user's buffer in place.
    fn decode_user_buf(&self, rv: i32) -> i32 {
        let buf = self.read_user_buf.borrow().clone();
        let Some(buf) = buf else {
            return 0;
        };
        buf.with_mut(|b| self.framer.borrow_mut().read(&mut b[..rv as usize])) as i32
    }

    /// The destination can be decoded in place. Its write cursor never
    /// overtakes the read cursor, even when the header straddles two reads.
    fn read_padding_v1_payload(self: &Rc<Self>) -> i32 {
        loop {
            let buf = self.read_user_buf.borrow().clone();
            let Some(buf) = buf else {
                return netbase::ERR_UNEXPECTED;
            };
            let weak = Rc::downgrade(self);
            let mut rv = self.transport_socket.read_async(
                buf,
                Box::new(move |rv| {
                    if let Some(s) = weak.upgrade() {
                        s.on_read_padding_v1_complete(rv);
                    }
                }),
            );
            if rv <= 0 {
                return rv;
            }
            rv = self.decode_user_buf(rv);
            if rv > 0 {
                return rv;
            }
        }
    }

    /// Returns the number of payload bytes consumed by one frame.
    pub(super) fn write(self: &Rc<Self>, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        match self.padding_type {
            PaddingType::None => self.write_no_padding(buf, callback),
            PaddingType::Variant1 => {
                if self.framer.borrow().num_written_frames < FIRST_PADDINGS {
                    return self.write_padding_v1(buf, callback);
                }
                self.write_no_padding(buf, callback)
            }
        }
    }

    fn write_no_padding(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.transport_socket.write_async(buf, callback)
    }

    fn rand_int_inclusive(&self, min: i32, max: i32) -> i32 {
        let mut entropy = self.entropy.borrow_mut();
        let source = entropy.as_mut().map(|r| r.as_mut() as &mut dyn Read);
        base::rand_int_inclusive(source, min, max).unwrap_or(ERR_FAILED)
    }

    fn write_padding_v1(self: &Rc<Self>, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        let padding_size = if self.direction == SERVER_SIDE {
            if buf.len() < 100 {
                self.rand_int_inclusive(MAX_PADDING_SIZE - buf.len() as i32, MAX_PADDING_SIZE)
            } else {
                self.rand_int_inclusive(0, MAX_PADDING_SIZE)
            }
        } else {
            self.rand_int_inclusive(0, MAX_PADDING_SIZE)
        };
        if padding_size < 0 {
            return padding_size;
        }

        // Reserve only the bytes the framer can use in a 64 KiB buffer.
        let mut padded = vec![0; (buf.len() + FRAME_HEADER_SIZE + padding_size as usize).min(MAX_BUFFER_SIZE)];
        let (write_buf_len, write_user_payload_len) =
            buf.with(|b| self.framer.borrow_mut().write(b, padding_size, &mut padded));
        self.write_user_payload_len.set(write_user_payload_len);
        padded.truncate(write_buf_len);
        *self.write_buf.borrow_mut() = Some(DrainableIOBuffer::new(IOBuffer::from_vec(padded)));

        let rv = self.write_padding_v1_drain();
        if rv == ERR_IO_PENDING {
            *self.write_callback.borrow_mut() = Some(callback);
            return rv;
        }
        self.finish_padding_write(rv)
    }

    fn on_write_padding_v1_complete(self: &Rc<Self>, rv: i32) {
        if self.write_callback.borrow().is_none() {
            return;
        }
        let mut rv = write_result(self.write_size.get(), rv);
        if rv > 0 {
            if let Some(b) = self.write_buf.borrow_mut().as_mut() {
                b.did_consume(rv);
            }
            rv = self.write_padding_v1_drain();
            if rv == ERR_IO_PENDING {
                return;
            }
        }
        rv = self.finish_padding_write(rv);
        let callback = self.write_callback.take();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    fn finish_padding_write(&self, rv: i32) -> i32 {
        self.write_buf.take();
        self.write_user_payload_len.set(0);
        rv
    }

    fn write_padding_v1_drain(self: &Rc<Self>) -> i32 {
        loop {
            let (data, mut remaining) = match self.write_buf.borrow().as_ref() {
                Some(b) if b.bytes_remaining() > 0 => (b.data(), b.bytes_remaining()),
                _ => break,
            };
            let payload_len = self.write_user_payload_len.get();
            if self.direction == SERVER_SIDE && payload_len > 200 && payload_len < 1024 {
                let size = self.rand_int_inclusive(100, 200);
                if size < 0 {
                    return size;
                }
                remaining = remaining.min(size);
            }
            let weak = Rc::downgrade(self);
            let mut rv = self.transport_socket.write_async(
                data.slice(..remaining as usize),
                Box::new(move |rv| {
                    if let Some(s) = weak.upgrade() {
                        s.on_write_padding_v1_complete(rv);
                    }
                }),
            );
            if rv == ERR_IO_PENDING {
                self.write_size.set(remaining);
                return rv;
            }
            rv = write_result(remaining, rv);
            if rv < 0 {
                return rv;
            }
            if let Some(b) = self.write_buf.borrow_mut().as_mut() {
                b.did_consume(rv);
            }
        }
        self.write_user_payload_len.get() as i32
    }
}
