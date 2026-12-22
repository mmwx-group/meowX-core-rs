// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/filter/brotli_source_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};

use super::*;
use crate::internal::net::base::{NetError, ERR_CONTENT_DECODING_FAILED};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecodingStatus {
    DecodingInProgress,
    DecodingDone,
    DecodingError,
}

struct BrotliSourceStream {
    brotli_state: Box<BrotliState<StandardAlloc, StandardAlloc, StandardAlloc>>,
    decoding_status: DecodingStatus,
    consumed_bytes: usize,
    produced_bytes: usize,
}

pub(super) fn create_brotli_source_stream(
    upstream: Rc<dyn SourceStream>,
) -> Rc<FilterSourceStream> {
    // No external dictionary is attached by CreateBrotliSourceStream.
    let source = BrotliSourceStream {
        // BrotliDecoderCreateInstance leaves BROTLI_DECODER_PARAM_LARGE_WINDOW
        // off. In this crate that is new_strict, plain new turns it on.
        brotli_state: Box::new(BrotliState::new_strict(
            StandardAlloc::default(),
            StandardAlloc::default(),
            StandardAlloc::default(),
        )),
        decoding_status: DecodingStatus::DecodingInProgress,
        consumed_bytes: 0,
        produced_bytes: 0,
    };
    FilterSourceStream::new(upstream, Box::new(source))
}

impl Decoder for BrotliSourceStream {
    fn filter_data(
        &mut self,
        output: &mut [u8],
        input: &[u8],
        _eof: bool,
    ) -> (usize, Result<usize, NetError>) {
        if self.decoding_status == DecodingStatus::DecodingDone {
            return (input.len(), Ok(0));
        }
        if self.decoding_status != DecodingStatus::DecodingInProgress {
            return (0, Err(ERR_CONTENT_DECODING_FAILED));
        }
        let mut available_in = input.len();
        let mut bytes_used = 0;
        let mut available_out = output.len();
        let mut bytes_written = 0;
        let mut total_out = 0;
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut bytes_used,
            input,
            &mut available_out,
            &mut bytes_written,
            output,
            &mut total_out,
            &mut self.brotli_state,
        );
        self.produced_bytes += bytes_written;
        self.consumed_bytes += bytes_used;
        match result {
            BrotliResult::NeedsMoreOutput => (bytes_used, Ok(bytes_written)),
            BrotliResult::ResultSuccess => {
                self.decoding_status = DecodingStatus::DecodingDone;
                (input.len(), Ok(bytes_written))
            }
            BrotliResult::NeedsMoreInput => {
                self.decoding_status = DecodingStatus::DecodingInProgress;
                (bytes_used, Ok(bytes_written))
            }
            BrotliResult::ResultFailure => {
                self.decoding_status = DecodingStatus::DecodingError;
                (bytes_used, Err(ERR_CONTENT_DECODING_FAILED))
            }
        }
    }
}
