// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/ssl/cert_compression.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};

use crate::internal::boringssl::ssl as bssl;

/// The decoder is a crate in this port (see PORTING.md). Like
/// BrotliDecoderDecompress, this ignores input left over after the stream.
pub(super) fn decompress_brotli_cert(uncompressed_len: usize, input: &[u8]) -> Option<Vec<u8>> {
    let mut data = vec![0; uncompressed_len];
    let (mut available_in, mut bytes_used) = (input.len(), 0);
    let (mut available_out, mut bytes_written) = (data.len(), 0);
    let mut total_out = 0;
    // BrotliDecoderDecompress leaves the large window extension off.
    let mut state =
        BrotliState::new_strict(StandardAlloc::default(), StandardAlloc::default(), StandardAlloc::default());
    let result = BrotliDecompressStream(
        &mut available_in,
        &mut bytes_used,
        input,
        &mut available_out,
        &mut bytes_written,
        &mut data,
        &mut total_out,
        &mut state,
    );
    if !matches!(result, BrotliResult::ResultSuccess) || bytes_written != uncompressed_len {
        return None;
    }
    Some(data)
}

pub(super) fn configure_certificate_compression(config: &mut bssl::Context) {
    config.add_cert_compression_alg(bssl::CertCompression {
        id: bssl::CERT_COMPRESSION_BROTLI,
        decompress: Some(Rc::new(decompress_brotli_cert)),
    });
}
