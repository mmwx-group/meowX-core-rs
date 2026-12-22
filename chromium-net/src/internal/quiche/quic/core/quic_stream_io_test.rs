// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of internal/quiche/quic/core/quic_stream_io_test.go (naiveproxy-go e610e492).
// Adapters for independent transport peers. Go blocks a goroutine in Read;
// here the test awaits the stream on the same thread as the session.

use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::internal::base::*;

/// Only the raw echo and migration peers use this reader. Keep all
/// application data on the same PeekRegion/MarkConsumed path as HTTP/3.
pub(super) struct TestStreamReader {
    stream: Rc<Stream>,
    offset: Cell<u64>,
    ready: Rc<tokio::sync::Notify>,
    deadline: tokio::time::Instant,
}

impl TestStreamReader {
    pub(super) fn new(st: &Rc<Stream>, timeout: TimeDelta) -> TestStreamReader {
        let ready = Rc::new(tokio::sync::Notify::new());
        let notify = ready.clone();
        *st.on_data_available.borrow_mut() = Some(Rc::new(move || {
            notify.notify_one();
            Ok(())
        }));
        let timeout = std::time::Duration::from_micros(timeout.in_microseconds() as u64);
        TestStreamReader {
            stream: st.clone(),
            offset: Cell::new(0),
            ready,
            deadline: tokio::time::Instant::now() + timeout,
        }
    }

    pub(super) async fn read(&self, dst: &mut [u8]) -> Result<usize, QuicError> {
        loop {
            let n = {
                let data = self.stream.peek_region(self.offset.get())?;
                let n = data.len().min(dst.len());
                dst[..n].copy_from_slice(&data[..n]);
                n
            };
            if n != 0 {
                self.offset.add(n as u64);
                self.stream.mark_consumed(n as u64);
                return Ok(n);
            }
            tokio::select! {
                _ = self.ready.notified() => {}
                _ = self.stream.session.done() => {
                    return Err(self.stream.session.err.borrow().clone().unwrap_or(QuicError::Closed));
                }
                _ = tokio::time::sleep_until(self.deadline) => return Err(QuicError::new("deadline exceeded")),
            }
        }
    }

    /// io.ReadAll
    pub(super) async fn read_all(&self) -> Result<Vec<u8>, QuicError> {
        let mut out = Vec::new();
        let mut buf = vec![0; 16384];
        loop {
            match self.read(&mut buf).await {
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(QuicError::Eof) => return Ok(out),
                Err(err) => return Err(err),
            }
        }
    }
}

impl Stream {
    /// AttachProxyHandle(nil, onCanWrite)
    pub(super) fn attach_writer(&self, on_can_write: impl Fn() + 'static) {
        self.attach_proxy_handle(Rc::new(|| Ok(())), Rc::new(on_can_write));
        *self.on_data_available.borrow_mut() = None;
    }

    /// AttachProxyHandle(nil, nil)
    pub(super) fn attach_empty_handle(&self) {
        self.attach_writer(|| {});
        *self.handle_can_write.borrow_mut() = None;
    }

    /// PeekRegion, as an owned copy
    pub(super) fn peek(&self, offset: u64) -> Result<Vec<u8>, QuicError> {
        Ok(self.peek_region(offset)?.to_vec())
    }

    pub(super) fn cancel_read(&self, code: u64) {
        if self.read_side_closed.get() {
            return;
        }
        if !self.fin_received.get() && !self.rst_received.get() {
            self.send_stop_sending(reset_error_from_ietf(code));
        } else {
            self.cancel_read_side(code);
        }
        self.session.signal();
    }

    pub(super) fn cancel_write(&self, code: u64) {
        if !same_object(self.session.stream(self.id).as_ref(), Some(&self.strong())) {
            return;
        }
        self.reset_write_side(reset_error_from_ietf(code));
    }

    pub(super) fn write_err(&self) -> Result<(), QuicError> {
        self.write_error()?;
        self.session.check_error()
    }
}
