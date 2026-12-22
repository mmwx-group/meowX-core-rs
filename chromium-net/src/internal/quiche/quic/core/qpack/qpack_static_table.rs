// Copyright 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_static_table.{h,cc} (via naiveproxy-go e610e492).

use std::sync::OnceLock;

use super::*;
use crate::internal::quiche::http2::hpack;

pub type QpackStaticEntry = hpack::HpackStaticEntry;
pub type QpackStaticTable = hpack::HpackStaticTable;

pub fn qpack_static_table_vector() -> &'static [QpackStaticEntry] {
    &QPACK_STATIC_TABLE
}

static SHARED_STATIC_TABLE: OnceLock<QpackStaticTable> = OnceLock::new();

pub fn obtain_qpack_static_table() -> &'static QpackStaticTable {
    SHARED_STATIC_TABLE.get_or_init(|| {
        let mut table = QpackStaticTable::default();
        table.initialize(qpack_static_table_vector());
        if !table.is_initialized() {
            panic!("empty QPACK static table");
        }
        table
    })
}
