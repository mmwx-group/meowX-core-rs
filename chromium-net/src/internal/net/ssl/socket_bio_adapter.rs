// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/socket_bio_adapter.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::mem;
use std::ops::Range;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl::{self as bssl, ErrWantRead, ErrWantWrite, Error};
use crate::internal::net::base::*;

pub(super) const DEFAULT_OPEN_SSL_BUFFER_SIZE: usize = bssl::SEALED_STORAGE_LEN;
/// Rust only: a read of at least this size goes past the empty read buffer. Only the body of
/// a large record is that long.
const DIRECT_READ_SIZE: usize = 8 * 1024;

/// The network sequence owns the BIO. A pending host write holds only its
/// own slice of ciphertext until completion.
pub(super) struct SocketBIOAdapter {
    pub(super) conn: Option<Rc<dyn TransportSocket>>,
    pub(super) runner: Rc<SingleThreadTaskRunner>,
    pub(super) weak_self: Weak<SocketBIOAdapter>,

    pub(super) read_buffer: RefCell<Option<Vec<u8>>>,
    pub(super) read_offset: Cell<usize>,
    /// The number of bytes in `read_buffer`.
    pub(super) read_result: Cell<usize>,
    pub(super) reading: Cell<bool>,
    /// EOF (0) or the net error that ended the read side.
    pub(super) read_err: Cell<Option<i32>>,

    pub(super) write_buffer: RefCell<Option<IOBuffer>>,
    /// The last write buffer without its storage, for `IOBuffer::refill`.
    write_shell: Cell<IOBuffer>,
    pub(super) write_offset: Cell<usize>,
    pub(super) write_used: Cell<usize>,
    pub(super) writing: Cell<bool>,
    pub(super) write_err: Cell<Option<NetError>>,
    pub(super) owner: Weak<SslClientSocketImpl>,
}

impl SocketBIOAdapter {
    pub(super) fn new(
        conn: Option<Rc<dyn TransportSocket>>,
        runner: &Rc<SingleThreadTaskRunner>,
        owner: Weak<SslClientSocketImpl>,
    ) -> Rc<SocketBIOAdapter> {
        Rc::new_cyclic(|weak| SocketBIOAdapter {
            conn,
            runner: runner.clone(),
            weak_self: weak.clone(),
            read_buffer: RefCell::new(None),
            read_offset: Cell::new(0),
            read_result: Cell::new(0),
            reading: Cell::new(false),
            read_err: Cell::new(None),
            write_buffer: RefCell::new(None),
            write_shell: Cell::default(),
            write_offset: Cell::new(0),
            write_used: Cell::new(0),
            writing: Cell::new(false),
            write_err: Cell::new(None),
            owner,
        })
    }

    pub(super) fn has_pending_read_data(&self) -> bool {
        self.read_result.get() > 0
    }

    pub(super) fn discard_read_buffer(&self) {
        if let Some(buf) = self.read_buffer.borrow_mut().take() {
            release_socket_buffer(buf);
        }
        self.read_result.set(0);
        self.read_offset.set(0);
    }

    /// BIORead. Buffered reads and socket read errors take precedence over a
    /// delayed write failure. Never wait for another read to report that failure.
    pub(super) fn read(&self, out: &mut [u8]) -> Result<usize, Error> {
        if out.is_empty() {
            return Ok(0);
        }
        self.check_write_error()?;
        if self.needs_socket_read() {
            self.socket_read();
        }
        self.read_buffered(out.len(), |data| out[..data.len()].copy_from_slice(data))
    }

    /// `read` of up to `max` bytes to the end of `out`.
    pub(super) fn read_append(&self, out: &mut Vec<u8>, max: usize) -> Result<usize, Error> {
        if max == 0 {
            return Ok(0);
        }
        self.check_write_error()?;
        if self.needs_socket_read() {
            if max < DIRECT_READ_SIZE {
                self.socket_read();
            } else {
                self.reading.set(true);
                let rv = self.transport_read_if_ready(out, max);
                if rv > 0 && rv as usize <= max {
                    self.reading.set(false);
                    return Ok(rv as usize);
                }
                if rv != ERR_IO_PENDING {
                    self.reading.set(false);
                    self.read_err.set(Some(if rv > 0 { ERR_CONNECTION_CLOSED } else { rv }));
                }
            }
        }
        self.read_buffered(max, |data| out.extend_from_slice(data))
    }

    fn check_write_error(&self) -> Result<(), Error> {
        match self.write_err.get() {
            // A write-side EOF is already a net error, which preserves
            // partial TLS input.
            Some(write_err) if self.read_result.get() == 0 && self.read_err.get().is_none() => {
                Err(Error::Net(write_err))
            }
            _ => Ok(()),
        }
    }

    fn needs_socket_read(&self) -> bool {
        self.read_result.get() == 0 && self.read_err.get().is_none() && !self.reading.get()
    }

    /// Hands up to `max` bytes of the read buffer to `copy`.
    fn read_buffered(&self, max: usize, copy: impl FnOnce(&[u8])) -> Result<usize, Error> {
        if self.read_result.get() == 0 {
            return Err(match self.read_err.get() {
                Some(0) => Error::Eof,
                Some(read_err) => Error::Net(read_err),
                None => ErrWantRead.into(),
            });
        }

        let (offset, end) = (self.read_offset.get(), self.read_result.get());
        let n = max.min(end - offset);
        match &*self.read_buffer.borrow() {
            Some(read_buffer) => copy(&read_buffer[offset..offset + n]),
            None => panic!("SocketBIOAdapter: missing read buffer"),
        };
        self.read_offset.set(offset + n);
        if self.read_offset.get() == self.read_result.get() {
            self.discard_read_buffer();
        }
        Ok(n)
    }

    pub(super) fn socket_read(&self) {
        const SIZE: usize = DEFAULT_OPEN_SSL_BUFFER_SIZE;
        let mut buf = acquire_read_buffer();

        self.reading.set(true);

        let rv = self.transport_read_if_ready(&mut buf, SIZE);
        if rv != ERR_IO_PENDING {
            self.handle_socket_read_result(buf, SIZE, rv);
        } else {
            release_socket_buffer(buf);
        }
    }

    pub(super) fn handle_socket_read_result(&self, buf: Vec<u8>, size: usize, rv: i32) {
        self.reading.set(false);
        if rv > 0 && rv as usize <= size {
            self.read_err.set(None);
            *self.read_buffer.borrow_mut() = Some(buf);
            self.read_result.set(rv as usize);
        } else {
            release_socket_buffer(buf);
            self.read_err.set(Some(if rv > 0 { ERR_CONNECTION_CLOSED } else { rv }));
        }
    }

    pub(super) fn on_socket_read_if_ready_complete(&self, rv: i32) {
        let Some(c) = self.owner.upgrade() else {
            return;
        };
        if c.closed.get() {
            return;
        }
        self.reading.set(false);
        // OK here is readiness, not a zero-byte read.
        self.read_err.set(if rv < 0 { Some(rv) } else { None });
        c.on_read_ready();
    }

    pub(super) fn discard_write_buffer(&self) {
        // A buffer that the transport still holds is left to it.
        if let Some(mut buf) = self.write_buffer.borrow_mut().take() {
            if let Some(storage) = buf.take_storage() {
                release_socket_buffer(storage);
                self.write_shell.set(buf);
            }
        }
        self.write_offset.set(0);
        self.write_used.set(0);
    }

    /// BIOWrite takes ownership of the ciphertext it can fit. A successful
    /// return acknowledges the copy, even if SocketWrite finds a socket error.
    pub(super) fn write(&self, mut data: &[u8]) -> Result<usize, Error> {
        if data.is_empty() {
            return Ok(0);
        }
        if let Some(write_err) = self.write_err.get() {
            return Err(Error::Net(write_err));
        }
        let write_buffer = self
            .write_buffer
            .borrow_mut()
            .get_or_insert_with(|| self.write_shell.take().refill(acquire_write_buffer()))
            .clone();
        if self.write_used.get() == write_buffer.len() {
            return Err(ErrWantWrite.into());
        }
        let mut bytes_copied = 0;
        let remaining_capacity = write_buffer.len() - self.write_offset.get();
        if self.write_used.get() < remaining_capacity {
            let chunk = write_buffer.slice(self.write_offset.get() + self.write_used.get()..).copy_from(data);
            data = &data[chunk..];
            bytes_copied += chunk;
            self.write_used.set(self.write_used.get() + chunk);
        }
        if !data.is_empty() && self.write_used.get() < write_buffer.len() {
            let write_offset = self.write_used.get() - remaining_capacity;
            let chunk = write_buffer.slice(write_offset..self.write_offset.get()).copy_from(data);
            bytes_copied += chunk;
            self.write_used.set(self.write_used.get() + chunk);
        }
        drop(write_buffer);
        self.start_socket_write();
        Ok(bytes_copied)
    }

    /// `write` for the whole range into an empty ring, which takes the storage over.
    pub(super) fn write_storage(&self, storage: &mut Vec<u8>, range: Range<usize>) -> Option<usize> {
        if self.write_err.get().is_some()
            || self.write_buffer.borrow().is_some()
            || storage.len() != DEFAULT_OPEN_SSL_BUFFER_SIZE
        {
            return None;
        }
        *self.write_buffer.borrow_mut() = Some(self.write_shell.take().refill(mem::take(storage)));
        self.write_offset.set(range.start);
        self.write_used.set(range.len());
        self.start_socket_write();
        // The same storage, still in the CPU cache, if the write has already completed.
        *storage = acquire_write_buffer();
        Some(range.len())
    }

    fn start_socket_write(&self) {
        self.socket_write();

        if self.write_err.get().is_some() && self.reading.get() {
            // Defer synchronous write errors until BIOWrite has returned.
            let a = self.weak_self.clone();
            self.runner.post_task(Box::new(move || {
                if let Some(a) = a.upgrade() {
                    a.call_on_read_ready();
                }
            }));
        }
    }

    pub(super) fn socket_write(&self) {
        while !self.writing.get() && self.write_err.get().is_none() && self.write_used.get() > 0 {
            let offset = self.write_offset.get();
            let data = match &*self.write_buffer.borrow() {
                Some(buf) => buf.slice(offset..offset + self.write_used.get().min(buf.len() - offset)),
                None => panic!("SocketBIOAdapter: missing write buffer"),
            };
            let write_size = data.len();

            self.writing.set(true);
            let rv = self.transport_write(data);
            if rv != ERR_IO_PENDING {
                self.handle_socket_write_result(write_size, rv);
            }
        }
    }

    pub(super) fn handle_socket_write_result(&self, size: usize, mut rv: i32) {
        self.writing.set(false);
        if rv == 0 || rv > 0 && rv as usize > size {
            // Go: io.ErrShortWrite.
            rv = ERR_FAILED;
        }
        if rv < 0 {
            self.write_err.set(Some(rv));
            self.discard_write_buffer();
            return;
        }

        let n = rv as usize;
        self.write_offset.set(self.write_offset.get() + n);
        self.write_used.set(self.write_used.get() - n);
        if self.write_offset.get() == DEFAULT_OPEN_SSL_BUFFER_SIZE {
            self.write_offset.set(0);
        }
        if self.write_used.get() == 0 {
            self.discard_write_buffer();
        }
    }

    pub(super) fn on_socket_write_complete(&self, size: usize, rv: i32) {
        let c = match self.owner.upgrade() {
            Some(c) if !c.closed.get() => c,
            _ => {
                self.writing.set(false);
                self.discard_write_buffer();
                return;
            }
        };
        let was_full = self.write_used.get() == DEFAULT_OPEN_SSL_BUFFER_SIZE;
        self.handle_socket_write_result(size, rv);
        let result = self.write_err.get(); // SocketWrite may fail synchronously on the next chunk.
        self.socket_write();
        if c.alert_pending.get() {
            if self.write_used.get() == 0 || self.write_err.get().is_some() {
                c.do_connect_callback(c.connect_result());
            }
            return;
        }
        if was_full {
            c.on_write_ready();
        } else if c.close_write.get() && (self.write_used.get() == 0 || self.write_err.get().is_some()) {
            self.complete_close_write(&c);
        }
        if c.closed.get() {
            return;
        }

        if result.is_some() && self.reading.get() {
            c.on_read_ready();
        }
    }

    fn call_on_read_ready(&self) {
        let Some(c) = self.owner.upgrade() else {
            return;
        };
        if !c.closed.get() && self.reading.get() {
            c.on_read_ready();
        }
    }

    pub(super) fn discard_buffers(&self) {
        self.discard_read_buffer();
        if !self.writing.get() {
            self.discard_write_buffer();
        }
    }
}
