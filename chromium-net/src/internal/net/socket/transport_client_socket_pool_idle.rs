// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::{time_ticks_now, TimeTicks};
use crate::internal::net::base::StreamSocket;

impl Pool {
    pub(super) fn cleanup_idle_sockets(&self, force: bool) {
        if self.idle_socket_count.get() == 0 {
            return;
        }
        let now = time_ticks_now();
        let mut i = 0;
        while let Some(g) = self.group_at(i) {
            self.cleanup_idle_sockets_in_group(force, &g, now);
            if g.is_empty() {
                i = self.remove_group_at(i);
            } else {
                i += 1;
            }
        }
    }

    pub(super) fn cleanup_idle_sockets_in_group(&self, force: bool, g: &Rc<Group>, now: TimeTicks) {
        let mut it = 0;
        while let Some(s) = g.idle_socket(it) {
            let mut should_clean_up = force;
            if now - s.start_time >= self.used_idle_socket_timeout {
                should_clean_up = true;
            }
            if !s.is_usable() {
                should_clean_up = true;
            }
            if should_clean_up {
                it = self.close_idle_socket(g, it);
                self.update_expandability_after_release();
            } else {
                it += 1;
            }
        }
    }

    pub(super) fn add_idle_socket(&self, socket: Rc<dyn StreamSocket>, g: &Rc<Group>) {
        socket.observe_idle_transport();
        g.idle_sockets.borrow_mut().push_back(IdleSocket {
            socket,
            start_time: time_ticks_now(),
        });
        self.idle_socket_count.set(self.idle_socket_count.get() + 1);
    }

    pub(super) fn close_one_idle_socket_except_in_group(
        &self,
        exception_group: Option<&Rc<Group>>,
    ) -> bool {
        let mut i = 0;
        while let Some(g) = self.group_at(i) {
            if exception_group.is_some_and(|exception_group| Rc::ptr_eq(&g, exception_group)) {
                i += 1;
                continue;
            }
            let has_idle_sockets = !g.idle_sockets.borrow().is_empty();
            if has_idle_sockets {
                self.close_idle_socket(&g, 0);
                if g.is_empty() {
                    self.remove_group_at(i);
                }
                self.update_expandability_after_release();
                return true;
            }
            i += 1;
        }
        false
    }

    /// list::erase returns the successor, which takes the erased index. The
    /// socket is closed after the pool is done, so that transport callbacks
    /// cannot reenter a partly updated group.
    pub(super) fn close_idle_socket(&self, g: &Rc<Group>, it: usize) -> usize {
        let idle_socket = g.idle_sockets.borrow_mut().remove(it);
        let idle_socket = idle_socket.expect("idle socket not in group");
        self.to_close.borrow_mut().push(idle_socket.socket);
        self.idle_socket_count.set(self.idle_socket_count.get() - 1);
        it
    }
}
