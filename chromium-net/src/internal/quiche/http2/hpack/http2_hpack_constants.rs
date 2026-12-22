// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/http2_hpack_constants.h in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

pub(super) const FIRST_DYNAMIC_TABLE_INDEX: u64 = 62;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HpackEntryType {
    /// Entry is an index into the static or dynamic table. Decoding it has no
    /// effect on the dynamic table.
    #[default]
    IndexedHeader,

    /// The entry contains a literal value. The name may be either a literal or a
    /// reference to an entry in the static or dynamic table.
    /// The entry is added to the dynamic table after decoding.
    IndexedLiteralHeader,

    /// The entry contains a literal value. The name may be either a literal or a
    /// reference to an entry in the static or dynamic table.
    /// The entry is not added to the dynamic table after decoding, but a proxy
    /// may choose to insert the entry into its dynamic table when forwarding
    /// to another endpoint.
    UnindexedLiteralHeader,

    /// The entry contains a literal value. The name may be either a literal or a
    /// reference to an entry in the static or dynamic table.
    /// The entry is not added to the dynamic table after decoding, and a proxy
    /// must NOT insert the entry into its dynamic table when forwarding to another
    /// endpoint.
    NeverIndexedLiteralHeader,

    /// Entry conveys the size limit of the dynamic table of the encoder to
    /// the decoder. May be used to flush the table by sending a zero and then
    /// resetting the size back up to the maximum that the encoder will use
    /// (within the limits of SETTINGS_HEADER_TABLE_SIZE sent by the
    /// decoder to the encoder, with the default of 4096 assumed).
    DynamicTableSizeUpdate,
}
