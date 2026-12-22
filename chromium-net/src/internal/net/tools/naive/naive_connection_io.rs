// Copyright 2020 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/naive_connection.cc (socket ownership and completion callbacks) in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::net::base::{self, CompletionOnceCallback, IOBuffer};
use crate::internal::net::http2;

impl Connection {
    /// The connected proxy socket. It exists from the completed connect until
    /// the connection is dropped.
    pub(super) fn server(&self) -> Rc<PaddingSocket> {
        self.server.borrow().clone().expect("no proxy socket")
    }

    /// Invalidate outstanding callbacks before disconnecting either endpoint.
    pub(super) fn finish_once(&self, f: impl FnOnce()) {
        if self.disconnected.replace(true) {
            return;
        }
        // The callbacks can drop the owner's reference.
        let _keep = self.weak_self.upgrade();
        f();
        let server = self.server.borrow().clone();
        if let Some(server) = server {
            server.cancel_pending_io();
        }
        self.server_read_buffer.take();
        for buffer in &self.write_buffers {
            buffer.take();
        }
        self.server_socket_handle.disconnect();
        self.server_socket_handle.reset();
    }

    pub(super) fn write(&self, to: Direction, data: IOBuffer) -> i32 {
        if to == SERVER_SIDE {
            return self.server().write(data, self.server_callback(Connection::on_server_write));
        }
        data.with(|b| self.client_socket.push(b, self.resume_client_push.waker()))
    }

    pub(super) fn server_callback(&self, f: fn(&Connection, i32)) -> CompletionOnceCallback {
        let weak = self.weak_self.clone();
        Box::new(move |rv| {
            if let Some(c) = weak.upgrade() {
                f(&c, rv);
            }
        })
    }

    /// The application has consumed the whole block.
    pub(super) fn on_client_push_complete(&self) {
        let n = self.write_buffers[CLIENT_SIDE].borrow().as_ref().map(|buf| buf.bytes_remaining());
        if let Some(n) = n {
            self.on_push_complete(SERVER_SIDE, CLIENT_SIDE, n);
        }
    }

    pub(super) fn on_server_read(&self, rv: i32) {
        let Some(buf) = self.server_read_buffer.borrow().clone() else {
            return;
        };
        if let Some(data) = self.pull_result(SERVER_SIDE, &buf, rv) {
            if self.push(SERVER_SIDE, CLIENT_SIDE, data) {
                self.pull(SERVER_SIDE, CLIENT_SIDE);
            }
        }
    }

    pub(super) fn on_server_write(&self, rv: i32) {
        self.on_push_complete(CLIENT_SIDE, SERVER_SIDE, rv);
    }

    /// CloseWrite drains every accepted application write before FIN.
    pub(super) fn close_server_write(&self) {
        self.fin_pending.set(true);
        let rv = self.server().transport_socket.close_write_async(self.server_callback(Connection::on_finish_write));
        if rv != base::ERR_IO_PENDING {
            self.on_finish_write(rv);
        }
    }

    pub(super) fn on_finish_write(&self, rv: i32) {
        if self.disconnected.get() {
            return;
        }
        self.fin_pending.set(false);
        self.client_socket.finish_write(http2::response_complete(rv).unwrap_or(rv));
        if self.errors[SERVER_SIDE].get() == Some(EOF) {
            self.on_pull_error(SERVER_SIDE, EOF);
        }
    }
}
