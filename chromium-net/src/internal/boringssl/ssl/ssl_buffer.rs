// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_buffer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::mem;
use std::ops::Range;

use super::*;

/// SSLBuffer. `ensure_cap` keeps the initial record header inline and allocates
/// anything larger. A peek of one short record must not pin a maximum-size
/// buffer on an idle socket.
///
/// C gets its storage from malloc without clearing it. Go recycles full-size records
/// through a pool and clears each one on release. Clearing 16 KB per record costs more
/// than the copies, so here a received record is appended to storage without contents,
/// `spare`, which stays within the connection and only until a read has to wait. Sealed
/// records (ciphertext) overwrite `SEALED_STORAGE`. Like C, this does not cleanse the
/// storage. The payload is not aligned either: the primitives take byte slices without an
/// alignment requirement.
#[derive(Default)]
pub(super) struct SslBuffer {
    /// The heap allocation, or without capacity if the contents are in `inline_buf`. Its
    /// length covers the contents, but not always the capacity `cap`.
    buf: Vec<u8>,
    inline_buf: [u8; RECORD_HEADER_LENGTH],
    offset: usize,
    size: usize,
    /// The capacity counting from `offset`.
    cap: usize,
    /// The storage of the previous record for the next `ensure_cap`. It has no contents.
    spare: Vec<u8>,
}

/// Holds any record of TLS 1.2 and later. It is the size of Chromium's BIO buffer, so that
/// `Transport::write_storage` can exchange the two.
pub(crate) const SEALED_STORAGE_LEN: usize = 17 * 1024;

thread_local! {
    /// The storage of the last record which was sealed and flushed on this thread.
    static SEALED_STORAGE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

impl SslBuffer {
    fn all(&self) -> &[u8] {
        if !self.is_allocated() {
            return &self.inline_buf;
        }
        &self.buf
    }

    fn all_mut(&mut self) -> &mut [u8] {
        if !self.is_allocated() {
            return &mut self.inline_buf;
        }
        &mut self.buf
    }

    pub(super) fn data(&self) -> &[u8] {
        &self.all()[self.offset..self.offset + self.size]
    }

    pub(super) fn data_mut(&mut self) -> &mut [u8] {
        let (offset, size) = (self.offset, self.size);
        &mut self.all_mut()[offset..offset + size]
    }

    /// The position of `data` in the storage.
    pub(super) fn offset(&self) -> usize {
        self.offset
    }

    /// Part of the storage, including data which has been consumed. Go keeps slices of
    /// the data for this.
    pub(super) fn storage(&self, range: Range<usize>) -> &[u8] {
        &self.all()[range]
    }

    pub(super) fn len(&self) -> usize {
        self.size
    }

    pub(super) fn is_empty(&self) -> bool {
        self.size == 0
    }

    pub(super) fn cap(&self) -> usize {
        self.cap
    }

    /// Whether the buffer holds a heap allocation. Go's tests compare `storage` to nil.
    pub(super) fn is_allocated(&self) -> bool {
        self.buf.capacity() != 0
    }

    #[cfg(test)]
    pub(super) fn has_spare(&self) -> bool {
        self.spare.capacity() != 0
    }

    pub(super) fn clear(&mut self) {
        *self = SslBuffer::default();
    }

    /// Empties the buffer, but keeps its storage as `spare`.
    fn recycle(&mut self) {
        let mut buf = mem::take(&mut self.buf);
        if buf.capacity() > self.spare.capacity() {
            buf.clear();
            self.spare = buf;
        }
        self.offset = 0;
        self.size = 0;
        self.cap = 0;
    }

    pub(super) fn ensure_cap(&mut self, new_cap: usize) -> Result<(), Error> {
        const SSL3_ALIGN_PAYLOAD: usize = 8;
        if new_cap > 0xffff - (SSL3_ALIGN_PAYLOAD - 1) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        if self.cap >= new_cap {
            return Ok(());
        }
        if new_cap <= self.inline_buf.len() {
            // The capacity only grows, so the old buffer is inline too.
            self.inline_buf.copy_within(self.offset..self.offset + self.size, 0);
        } else {
            let mut buf = mem::take(&mut self.spare);
            if buf.capacity() < new_cap {
                buf = Vec::with_capacity(new_cap);
            }
            buf.extend_from_slice(self.data());
            self.buf = buf;
        }
        self.offset = 0;
        self.cap = new_cap;
        Ok(())
    }

    /// `ensure_cap` for the empty write buffer.
    pub(super) fn ensure_sealed_cap(&mut self, new_cap: usize) -> Result<(), Error> {
        if new_cap <= MAX_PLAIN_LENGTH || new_cap > SEALED_STORAGE_LEN {
            return self.ensure_cap(new_cap);
        }
        self.buf = SEALED_STORAGE.take();
        self.buf.resize(SEALED_STORAGE_LEN, 0);
        self.offset = 0;
        self.cap = new_cap;
        Ok(())
    }

    /// Reads up to `max` bytes behind the contents.
    fn read_from(&mut self, transport: &mut dyn Transport, max: usize) -> Result<usize, Error> {
        let n = if self.is_allocated() {
            self.buf.truncate(self.offset + self.size);
            transport.read_append(&mut self.buf, max)?
        } else {
            transport.read(&mut self.remaining()[..max])?
        };
        self.did_write(n);
        Ok(n)
    }

    pub(super) fn remaining(&mut self) -> &mut [u8] {
        let (start, end) = (self.offset + self.size, self.offset + self.cap);
        if self.is_allocated() && self.buf.len() < end {
            self.buf.resize(end, 0);
        }
        &mut self.all_mut()[start..end]
    }

    pub(super) fn did_write(&mut self, n: usize) {
        assert!(n <= self.cap - self.size, "invalid TLS buffer write size");
        self.size += n;
    }

    pub(super) fn consume(&mut self, n: usize) {
        assert!(n <= self.size, "invalid TLS buffer consume size");
        self.offset += n;
        self.size -= n;
        self.cap -= n;
    }

    pub(super) fn discard_consumed(&mut self) {
        if self.size == 0 {
            self.recycle();
        }
    }
}

impl Connection {
    pub(super) fn tls_read_buffer_extend_to(&mut self, size: usize) -> Result<(), Error> {
        let buf = &mut self.read_buffer;
        let Some(transport) = &mut self.transport else {
            return Err(SSL_R_BIO_NOT_SET.into());
        };
        if size > buf.cap() {
            return Err(SSL_R_BUFFER_TOO_SMALL.into());
        }
        let mut empty_reads = 0;
        while buf.len() < size {
            let want = size - buf.len();
            match buf.read_from(&mut **transport, want) {
                Ok(0) => {
                    empty_reads += 1;
                    if empty_reads >= 100 {
                        return Err(Error::NoProgress);
                    }
                }
                Ok(_) => empty_reads = 0,
                Err(Error::Eof) if !buf.is_empty() => return Err(Error::UnexpectedEof),
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    pub(super) fn read_buffer_extend_to(&mut self, size: usize) -> Result<(), Error> {
        self.read_buffer.discard_consumed();
        self.read_buffer.ensure_cap(size)?;
        if self.transport.is_none() {
            return Err(SSL_R_BIO_NOT_SET.into());
        }
        let result = self.tls_read_buffer_extend_to(size);
        if result.is_err() {
            self.read_buffer.discard_consumed();
            self.read_buffer.spare = Vec::new();
        }
        result
    }

    /// handle_open_record returns whether to retry with the next or extended
    /// record. A successful open lends its storage to `pending_app_data` until
    /// SSL_read consumes it.
    ///
    /// `consumed` counts from the start of the read buffer's data, which has to be back in
    /// place. `err` is the error that came with `OpenRecordError`.
    pub(super) fn handle_open_record(
        &mut self,
        ret: OpenRecordResult,
        consumed: usize,
        alert: u8,
        err: Result<(), Error>,
    ) -> Result<bool, Error> {
        if ret != OpenRecordPartial {
            self.read_buffer.consume(consumed);
        }
        if ret != OpenRecordSuccess {
            self.read_buffer.discard_consumed();
        }
        match ret {
            OpenRecordSuccess => return Ok(false),
            OpenRecordPartial => {
                self.read_buffer_extend_to(consumed)?;
                return Ok(true);
            }
            OpenRecordDiscard => return Ok(true),
            OpenRecordCloseNotify => return Err(Error::Eof),
            OpenRecordError => {
                if alert != 0 {
                    self.send_alert(ALERT_FATAL, alert);
                }
            }
        }
        err.map(|()| false)
    }

    pub(super) fn tls_write_buffer_flush(&mut self) -> Result<(), Error> {
        let buf = &mut self.write_buffer;
        let Some(transport) = &mut self.transport else {
            return Err(SSL_R_BIO_NOT_SET.into());
        };
        while !buf.is_empty() {
            let range = buf.offset..buf.offset + buf.size;
            let n = match transport.write_storage(&mut buf.buf, range) {
                Some(n) => n,
                None => transport.write(buf.data())?,
            };
            if n == 0 {
                return Err(Error::ShortWrite);
            }
            buf.consume(n);
        }
        if buf.buf.len() == SEALED_STORAGE_LEN {
            SEALED_STORAGE.set(mem::take(&mut buf.buf));
        }
        buf.clear();
        Ok(())
    }

    pub(super) fn write_buffer_flush(&mut self) -> Result<(), Error> {
        if self.transport.is_none() {
            return Err(SSL_R_BIO_NOT_SET.into());
        }
        self.tls_write_buffer_flush()
    }
}
