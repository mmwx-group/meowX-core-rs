// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/naive_proxy.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Package naive manages proxy partitions, preambles, padding and relaying.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{RepeatingTimer, TimeDelta, TimeTicks};
use crate::internal::net::base::{self, NetError};

const IDLE_CHECK_PERIOD: TimeDelta = TimeDelta::from_minutes(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProxyState {
    Accept,
    AcceptComplete,
    Preamble,
    PreambleComplete,
    Connect,
    None,
}
use ProxyState as State;

pub(super) struct Tunnel {
    pub(super) nak: base::NetworkAnonymizationKey,
    pub(super) deadline: Option<TimeTicks>,
    pub(super) url_getter: Option<Rc<PreambleGetter>>,
}

pub struct Proxy {
    pub(super) weak_self: Weak<Proxy>,
    pub(super) concurrency: u32,
    tunnel_timeout: TimeDelta,
    idle_timeout: TimeDelta,
    last_proxy_server: Option<base::ProxyServer>,
    pub(super) context: UrlRequestContext,

    pub(super) next_id: Cell<u32>,
    pub(super) next_state: Cell<State>,
    pub(super) tunnels: RefCell<BTreeMap<u32, Tunnel>>,
    pub(super) connection_by_id: RefCell<BTreeMap<u32, Rc<Connection>>>,

    pub(super) closed: Cell<bool>,
    pub(super) accept_ready: Cell<bool>,
    pub(super) waiting: RefCell<VecDeque<Rc<DialRequest>>>,
    pub(super) accepted: RefCell<Option<Rc<DialRequest>>>,
    pub(super) cleanup_timer: RepeatingTimer,
}

impl Proxy {
    pub(super) fn new(config: &Config, context: UrlRequestContext) -> Rc<Proxy> {
        let session = context.session.clone();
        let chain = &session.context.chain;
        let p = Rc::new_cyclic(|weak_self| Proxy {
            weak_self: weak_self.clone(),
            concurrency: config.insecure_concurrency as u32,
            tunnel_timeout: TimeDelta::from_seconds(i64::from(config.tunnel_timeout)),
            idle_timeout: TimeDelta::from_seconds(i64::from(config.idle_timeout)),
            last_proxy_server: (!chain.is_direct()).then(|| chain.last().clone()),
            context,
            next_id: Cell::new(0),
            next_state: Cell::new(State::Accept),
            tunnels: RefCell::default(),
            connection_by_id: RefCell::default(),
            closed: Cell::new(false),
            accept_ready: Cell::new(false),
            waiting: RefCell::default(),
            accepted: RefCell::new(None),
            cleanup_timer: RepeatingTimer::new(),
        });
        p.post_io_complete();
        let weak = p.weak_self.clone();
        p.cleanup_timer.start(
            &session.context.runner,
            IDLE_CHECK_PERIOD,
            Rc::new(move || {
                if let Some(p) = weak.upgrade() {
                    p.clean_up_idle_connections(TimeTicks::now());
                }
            }),
        );
        p
    }

    fn post_io_complete(&self) {
        let weak = self.weak_self.clone();
        self.context.session.context.runner.post_task(Box::new(move || {
            if let Some(p) = weak.upgrade() {
                p.on_io_complete(base::OK);
            }
        }));
    }

    pub(super) fn destroy_tunnels(&self) {
        // The upstream vector is destroyed from the end. Only materialized
        // slots exist here, even if the configured concurrency is very large.
        let tunnels = self.tunnels.take();
        for t in tunnels.into_values().rev() {
            if let Some(g) = t.url_getter {
                g.reset(true);
            }
        }
    }

    pub(super) fn on_io_complete(&self, result: i32) {
        let rv = self.do_loop(result);
        if rv != base::ERR_IO_PENDING {
            self.post_io_complete();
        }
    }

    fn do_loop(&self, last_io_result: i32) -> i32 {
        let mut rv = last_io_result;
        loop {
            let state = self.next_state.replace(State::None);
            rv = match state {
                State::Accept => self.do_accept(),
                State::AcceptComplete => self.do_accept_complete(rv),
                State::Preamble => self.do_preamble(),
                State::PreambleComplete => self.do_preamble_complete(rv),
                State::Connect => self.do_connect(),
                State::None => panic!("invalid NaiveProxy state"),
            };
            if rv == base::ERR_IO_PENDING || self.next_state.get() == State::None {
                return rv;
            }
        }
    }

    /// dial supplies one endpoint for each outstanding Accept.
    fn do_accept(&self) -> i32 {
        self.next_state.set(State::AcceptComplete);
        self.accept_ready.set(true);
        self.maybe_accept();
        base::ERR_IO_PENDING
    }

    pub(super) fn tunnel_index(&self) -> u32 {
        self.next_id.get() % self.concurrency
    }

    fn do_accept_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            self.next_state.set(State::Accept);
            let accepted = self.accepted.take();
            if let Some(accepted) = accepted {
                accepted.complete(Err(result.into()));
            }
            return base::OK;
        }

        // A wrapped 32-bit ID must not replace a live connection.
        while self.connection_by_id.borrow().contains_key(&self.next_id.get()) {
            self.next_id.set(self.next_id.get().wrapping_add(1));
        }
        let index = self.tunnel_index();
        let now = TimeTicks::now();
        self.next_state.set(State::Connect);
        let mut old = None;
        let mut current = None;
        {
            // Materialize each slot on first use. Only the accept loop rotates it.
            let mut tunnels = self.tunnels.borrow_mut();
            let t = tunnels.entry(index).or_insert_with(|| Tunnel {
                nak: base::create_transient(),
                deadline: None,
                url_getter: None,
            });
            if self.is_session_capable() {
                match t.deadline {
                    None => {
                        t.deadline = Some(now + self.tunnel_timeout);
                        self.next_state.set(State::Preamble);
                    }
                    Some(deadline) if now > deadline => {
                        t.nak = base::create_transient();
                        t.deadline = Some(now + self.tunnel_timeout);
                        old = t.url_getter.take();
                        self.next_state.set(State::Preamble);
                    }
                    Some(_) => current = t.url_getter.clone(),
                }
            }
        }
        if let Some(old) = old {
            old.reset(false);
        }
        if let Some(current) = current {
            current.start_one();
        }
        base::OK
    }

    fn do_preamble(&self) -> i32 {
        let index = self.tunnel_index();
        let nak = self.tunnels.borrow()[&index].nak.clone();
        let getter = PreambleGetter::new(&self.context.session, nak, &self.context.delegate);
        if let Some(t) = self.tunnels.borrow_mut().get_mut(&index) {
            t.url_getter = Some(getter.clone());
        }
        self.next_state.set(State::PreambleComplete);
        let weak = self.weak_self.clone();
        getter.start(
            Some(Box::new(move |rv| {
                if let Some(p) = weak.upgrade() {
                    p.on_io_complete(rv);
                }
            })),
            0,
        )
    }

    fn do_preamble_complete(&self, _result: i32) -> i32 {
        // The upstream warning does not stop the subsequent CONNECT.
        // do_connect checks the caller's cancellation separately.
        self.next_state.set(State::Connect);
        base::OK
    }

    fn do_connect(&self) -> i32 {
        self.next_state.set(State::Accept);
        let d = self.accepted.take().expect("connect without an accepted dial");
        if let Some(err) = self.dial_error(&d) {
            d.complete(Err(err.into()));
            return base::OK;
        }

        let id = self.next_id.get();
        let nak = self.tunnels.borrow()[&self.tunnel_index()].nak.clone();
        let conn = Connection::new(id, &self.context, nak);
        conn.dial.replace(Some(d.clone()));
        d.conn.replace(Some(Rc::downgrade(&conn)));
        self.connection_by_id.borrow_mut().insert(id, conn.clone());
        self.next_id.set(id.wrapping_add(1));

        let weak = self.weak_self.clone();
        let result = conn.connect(Box::new(move |conn, result| {
            if let Some(p) = weak.upgrade() {
                p.on_connect_complete(conn, result);
            }
        }));
        if result == base::ERR_IO_PENDING {
            // A pending CONNECT does not prevent the next Accept.
            return base::OK;
        }
        self.handle_connect_result(&conn, result);
        base::OK
    }

    pub(super) fn on_connect_complete(&self, conn: &Rc<Connection>, result: i32) {
        // A wrapped ID can already belong to another connection.
        if self.is_current(conn) {
            self.handle_connect_result(conn, result);
        }
    }

    fn handle_connect_result(&self, conn: &Rc<Connection>, result: i32) {
        let Some(d) = conn.dial.take() else {
            return;
        };
        let result = self.dial_error(&d).unwrap_or(result);
        if result != base::OK {
            let failure = conn.server_socket_handle.connect_failure();
            self.close_connection(conn);
            conn.disconnect(result);
            d.complete(Err(DialError { error: result, failure }));
        } else {
            self.do_run(conn);
            let proxy_addr = conn.server().transport_socket.remote_addr();
            d.complete(Ok(conn.client_socket.application_side(proxy_addr)));
        }
    }

    /// Run always starts two pending Pulls. There is no synchronous early
    /// read from an accepted SOCKS socket in the outbound API.
    fn do_run(&self, conn: &Rc<Connection>) {
        let weak = self.weak_self.clone();
        conn.run(Box::new(move |conn, _result| {
            // Handling the Run result only releases the connection.
            if let Some(p) = weak.upgrade() {
                p.close_connection(conn);
            }
        }));
    }

    /// Drop ownership before finish_once releases the socket to the pool.
    pub(super) fn close_connection(&self, conn: &Rc<Connection>) {
        if self.is_current(conn) {
            let conn = self.connection_by_id.borrow_mut().remove(&conn.id);
            drop(conn);
        }
    }

    fn is_current(&self, conn: &Rc<Connection>) -> bool {
        self.connection_by_id.borrow().get(&conn.id).is_some_and(|current| Rc::ptr_eq(current, conn))
    }

    fn is_session_capable(&self) -> bool {
        self.last_proxy_server.as_ref().is_some_and(|server| server.is_secure_http_like())
    }

    pub(super) fn clean_up_idle_connections(&self, now: TimeTicks) {
        // connection_by_id is ordered, as the std::map upstream.
        let mut idle_conns = Vec::new();
        {
            let tunnels = self.tunnels.borrow();
            for (id, conn) in self.connection_by_id.borrow().iter() {
                let idle = now - conn.get_last_write_time();
                let mut idle_timeout = self.idle_timeout;
                if let Some(Tunnel { nak, deadline: Some(deadline), .. }) = tunnels.get(&(id % self.concurrency)) {
                    if conn.network_anonymization_key() != nak || now > *deadline {
                        idle_timeout = self.idle_timeout / 10;
                    }
                }
                if idle > idle_timeout {
                    idle_conns.push(conn.clone());
                }
            }
        }

        for conn in idle_conns {
            self.disconnect_connection(&conn, base::ERR_TIMED_OUT);
            // A pending Connect has no Run callback to remove it.
            self.close_connection(&conn);
        }
        self.close_idle_connections();
    }

    pub(super) fn dial_error(&self, d: &DialRequest) -> Option<NetError> {
        if self.closed.get() {
            return Some(ERR_CLOSED);
        }
        d.canceled.get().then_some(base::ERR_ABORTED)
    }
}
