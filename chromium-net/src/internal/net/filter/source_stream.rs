// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/filter/source_stream.h and net/filter/source_stream_type.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::net::base::{CompletionOnceCallback, IOBuffer};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceStreamType {
    Brotli = 0,
    Deflate,
    Gzip,
    Zstd,
    Unknown,
    None,
}

/// SourceStream delivers a single net::SourceStream::Read result. Positive
/// sizes are data and zero is end of stream. Only ERR_IO_PENDING transfers
/// the output buffer and the callback to the source.
pub trait SourceStream {
    fn read_data(&self, dest: IOBuffer, callback: CompletionOnceCallback) -> i32;
}
