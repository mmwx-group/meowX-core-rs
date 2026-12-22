// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/tcp_connect_job_connector.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{
    close_host, HostConn, LoadState, ERR_IO_PENDING, ERR_NAME_NOT_RESOLVED,
    ERR_NETWORK_IO_SUSPENDED, OK,
};

// kWaitForCryptoReady is missing: the resolver supplies a final result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConnectorState {
    ConnectorNone,
    WaitForIPEndPoint,
    ObtainIPEndPoint,
    TcpConnect,
    TcpConnectComplete,
    VerifyIPEndPointUsable,
    ConnectorDone,
}

pub(super) struct TcpConnector {
    weak_self: Weak<TcpConnector>,
    parent: Weak<TcpConnectJob>,
    current_address: Cell<Option<SocketAddr>>,
    next_state: Cell<ConnectorState>,
    transport_socket: RefCell<Option<HostConn>>,
}

impl TcpConnector {
    pub(super) fn new(parent: Weak<TcpConnectJob>, next_state: ConnectorState) -> Rc<TcpConnector> {
        Rc::new_cyclic(|weak| TcpConnector {
            weak_self: weak.clone(),
            parent,
            current_address: Cell::new(None),
            next_state: Cell::new(next_state),
            transport_socket: RefCell::new(None),
        })
    }

    // The job owns its connector and calls into it, or a host completion has
    // just found both alive.
    fn parent(&self) -> Rc<TcpConnectJob> {
        self.parent
            .upgrade()
            .expect("TCP connector outlived its job")
    }

    pub(super) fn is_done(&self) -> bool {
        self.next_state.get() == ConnectorState::ConnectorDone
    }

    pub(super) fn try_advance_state(&self) -> i32 {
        if self.next_state.get() == ConnectorState::WaitForIPEndPoint {
            self.next_state.set(ConnectorState::ObtainIPEndPoint);
        } else {
            return ERR_IO_PENDING;
        }
        self.do_loop(OK)
    }

    pub(super) fn get_load_state(&self) -> LoadState {
        match self.next_state.get() {
            ConnectorState::WaitForIPEndPoint
            | ConnectorState::ObtainIPEndPoint
            | ConnectorState::VerifyIPEndPointUsable => LoadState::LoadStateResolvingHost,
            ConnectorState::TcpConnect
            | ConnectorState::TcpConnectComplete
            | ConnectorState::ConnectorDone => LoadState::LoadStateConnecting,
            ConnectorState::ConnectorNone => panic!("invalid TCP connector state"),
        }
    }

    pub(super) fn pass_socket(&self) -> Option<HostConn> {
        self.transport_socket.borrow_mut().take()
    }

    fn on_io_complete(&self, result: i32) {
        let rv = self.do_loop(result);
        if rv != ERR_IO_PENDING {
            self.parent().on_connector_complete(rv, self);
        }
    }

    fn do_loop(&self, result: i32) -> i32 {
        let mut rv = result;
        loop {
            let state = self.next_state.replace(ConnectorState::ConnectorNone);
            rv = match state {
                ConnectorState::ObtainIPEndPoint => self.do_obtain_ip_end_point(),
                ConnectorState::TcpConnect => self.do_tcp_connect(),
                ConnectorState::TcpConnectComplete => self.do_tcp_connect_complete(rv),
                ConnectorState::VerifyIPEndPointUsable => self.do_verify_ip_end_point_usable(),
                _ => panic!("invalid TCP connector state"),
            };
            if rv == ERR_IO_PENDING || self.next_state.get() == ConnectorState::ConnectorDone {
                return rv;
            }
        }
    }

    fn do_obtain_ip_end_point(&self) -> i32 {
        match self.parent().get_next_ip_end_point() {
            Err(err) => {
                if err == ERR_IO_PENDING {
                    self.next_state.set(ConnectorState::WaitForIPEndPoint);
                    return ERR_IO_PENDING;
                }
                self.on_done();
                err
            }
            Ok(endpoint) => {
                self.current_address.set(Some(endpoint));
                self.next_state.set(ConnectorState::TcpConnect);
                OK
            }
        }
    }

    fn do_tcp_connect(&self) -> i32 {
        self.next_state.set(ConnectorState::TcpConnectComplete);
        let j = self.parent();
        j.state
            .set(j.get_load_state(), j.has_established_connection.get());
        let dial = j.network.dial.clone();
        let address = self
            .current_address
            .get()
            .expect("TCP connector has an address");
        let connector = self.weak_self.clone();
        // Go closes a socket that the host delivers after OnTimeout or after
        // the sequence has shut down. Either one drops this future here, so
        // the host never gets to deliver it.
        j.spawn_host(async move {
            let result = dial("tcp", address).await;
            let Some(c) = connector.upgrade() else {
                return;
            };
            let rv = match result {
                Ok(conn) => {
                    *c.transport_socket.borrow_mut() = Some(conn);
                    OK
                }
                Err(err) => host_error(err),
            };
            c.on_io_complete(rv);
        });
        ERR_IO_PENDING
    }

    fn do_tcp_connect_complete(&self, result: i32) -> i32 {
        if result != OK {
            return self.on_endpoint_failed(result);
        }
        let parent = self.parent();
        parent.has_established_connection.set(true);
        self.next_state.set(ConnectorState::VerifyIPEndPointUsable);
        parent.state.set(
            parent.get_load_state(),
            parent.has_established_connection.get(),
        );
        OK
    }

    fn do_verify_ip_end_point_usable(&self) -> i32 {
        // FindServiceEndpoint searches one immutable, crypto-ready endpoint.
        let endpoint = self.parent().endpoint.borrow().addr;
        if endpoint != self.current_address.get() {
            return self.on_endpoint_failed(ERR_NAME_NOT_RESOLVED);
        }
        self.on_done();
        OK
    }

    fn on_endpoint_failed(&self, err: i32) -> i32 {
        let parent = self.parent();
        if err != ERR_NAME_NOT_RESOLVED {
            parent.last_attempt.set(err);
        }
        let transport_socket = self.transport_socket.borrow_mut().take();
        if let Some(transport_socket) = transport_socket {
            close_host(Some(&parent.runner), transport_socket, None);
        }
        self.current_address.set(None);
        if err == ERR_NETWORK_IO_SUSPENDED {
            self.on_done();
            return err;
        }
        self.next_state.set(ConnectorState::ObtainIPEndPoint);
        OK
    }

    fn on_done(&self) {
        self.next_state.set(ConnectorState::ConnectorDone);
    }
}
