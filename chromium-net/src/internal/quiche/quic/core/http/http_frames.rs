// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/http_frames.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameType(pub u64);

impl FrameType {
    pub const DATA: FrameType = FrameType(0x0);
    pub const HEADERS: FrameType = FrameType(0x1);
    pub const CANCEL_PUSH: FrameType = FrameType(0x3);
    pub const SETTINGS: FrameType = FrameType(0x4);
    pub const PUSH_PROMISE: FrameType = FrameType(0x5);
    pub const GO_AWAY: FrameType = FrameType(0x7);
    pub const ORIGIN: FrameType = FrameType(0xc);
    pub const MAX_PUSH_ID: FrameType = FrameType(0xd);
    pub const ACCEPT_CH: FrameType = FrameType(0x89);
    pub const PRIORITY_UPDATE_REQUEST_STREAM: FrameType = FrameType(0xf0700);
    pub const WEB_TRANSPORT_STREAM: FrameType = FrameType(0x41);
    pub const METADATA: FrameType = FrameType(0x4d);
}

/// Ordered by identifier. Go keeps a hash table and sorts to serialize.
pub type SettingsFrame = BTreeMap<u64, u64>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GoAwayFrame {
    pub id: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OriginFrame {
    pub origins: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PriorityUpdateFrame {
    pub prioritized_element_id: u64,
    pub priority_field_value: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptCHPair {
    pub origin: Vec<u8>,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptCHFrame {
    pub entries: Vec<AcceptCHPair>,
}
