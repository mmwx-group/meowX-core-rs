// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection_id.{cc,h} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::fmt;
use std::rc::Rc;

pub(super) const MAX_CONNECTION_ID_LENGTH: usize = 20;
pub(super) const DEFAULT_CONNECTION_ID_LENGTH: usize = 8;
pub(super) const MINIMUM_INITIAL_CONNECTION_ID_LENGTH: usize = 8;

/// A connection ID owns its bytes and is copied with every packet header, so
/// copies share one immutable allocation. The empty ID allocates nothing.
/// IDs compare by both length and contents.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub(super) struct ConnectionID(Option<Rc<[u8]>>);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ConnectionIDIncluded {
    /// The zero value of the Go type.
    #[default]
    Unset = 0,
    ConnectionIDPresent = 1,
    ConnectionIDAbsent = 2,
}

/// fmt's %x of a byte string.
pub(super) fn hex_bytes(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

impl ConnectionID {
    pub(super) fn new(data: &[u8]) -> ConnectionID {
        if data.is_empty() {
            return ConnectionID(None);
        }
        ConnectionID(Some(Rc::from(data)))
    }
    pub(super) fn data(&self) -> &[u8] {
        self.0.as_deref().unwrap_or(&[])
    }
    pub(super) fn len(&self) -> usize {
        self.data().len()
    }
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub(super) fn less(&self, other: &ConnectionID) -> bool {
        if self.len() < other.len() {
            return true;
        }
        if self.len() > other.len() {
            return false;
        }
        self.data() < other.data()
    }
}

impl fmt::Display for ConnectionID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("0");
        }
        f.write_str(&hex_bytes(self.data()))
    }
}

impl fmt::Debug for ConnectionID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
