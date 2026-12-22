// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/filter/filter_source_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Decodes HTTP content encodings on proxy preamble responses.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base;
use crate::internal::net::base::{
    CompletionOnceCallback, DrainableIOBuffer, IOBuffer, NetError, ERR_IO_PENDING, ERR_UNEXPECTED,
    OK,
};

pub(super) const BUFFER_SIZE: usize = 32 * 1024;

pub(super) trait Decoder {
    /// Returns the number of input bytes consumed, which is meaningful on
    /// errors too, and the number of output bytes written.
    fn filter_data(
        &mut self,
        output: &mut [u8],
        input: &[u8],
        eof: bool,
    ) -> (usize, Result<usize, NetError>);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    None,
    ReadData,
    ReadDataComplete,
    FilterData,
}

pub(super) struct FilterSourceStream {
    weak_self: Weak<FilterSourceStream>,
    upstream: Rc<dyn SourceStream>,
    pub(super) decoder: RefCell<Box<dyn Decoder>>,
    next_state: Cell<State>,
    input_buffer: RefCell<IOBuffer>,
    drainable_input_buffer: RefCell<DrainableIOBuffer>,
    output_buffer: RefCell<IOBuffer>,
    callback: RefCell<Option<CompletionOnceCallback>>,
    upstream_end_reached: Cell<bool>,
}

impl SourceStream for FilterSourceStream {
    fn read_data(&self, output_buffer: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if output_buffer.is_empty() {
            return 0;
        }
        if self.input_buffer.borrow().is_null() {
            *self.input_buffer.borrow_mut() = IOBuffer::new(BUFFER_SIZE);
            self.next_state.set(State::ReadData);
        } else {
            self.next_state.set(State::FilterData);
        }
        *self.output_buffer.borrow_mut() = output_buffer;
        let rv = self.do_loop(OK);
        if rv == ERR_IO_PENDING {
            *self.callback.borrow_mut() = Some(callback);
        } else {
            self.output_buffer.take();
        }
        rv
    }
}

impl FilterSourceStream {
    pub(super) fn new(
        upstream: Rc<dyn SourceStream>,
        decoder: Box<dyn Decoder>,
    ) -> Rc<FilterSourceStream> {
        Rc::new_cyclic(|weak_self| FilterSourceStream {
            weak_self: weak_self.clone(),
            upstream,
            decoder: RefCell::new(decoder),
            next_state: Cell::new(State::None),
            input_buffer: RefCell::default(),
            drainable_input_buffer: RefCell::default(),
            output_buffer: RefCell::default(),
            callback: RefCell::default(),
            upstream_end_reached: Cell::new(false),
        })
    }

    fn on_io_complete(&self, rv: i32) {
        let rv = self.do_loop(rv);
        if rv != ERR_IO_PENDING {
            let callback = self.callback.take();
            self.output_buffer.take();
            if let Some(callback) = callback {
                callback(rv);
            }
        }
    }

    fn do_loop(&self, result: i32) -> i32 {
        let mut rv = result;
        loop {
            let state = self.next_state.replace(State::None);
            match state {
                State::ReadData => rv = self.do_read_data(),
                State::ReadDataComplete => rv = self.do_read_data_complete(rv),
                State::FilterData => rv = self.do_filter_data(),
                State::None => return ERR_UNEXPECTED,
            }
            if rv == ERR_IO_PENDING || self.next_state.get() == State::None {
                return rv;
            }
        }
    }

    fn do_read_data(&self) -> i32 {
        self.next_state.set(State::ReadDataComplete);
        let input_buffer = self.input_buffer.borrow().clone();
        let weak_self = self.weak_self.clone();
        self.upstream.read_data(
            input_buffer,
            Box::new(move |rv| {
                if let Some(s) = weak_self.upgrade() {
                    s.on_io_complete(rv);
                }
            }),
        )
    }

    fn do_read_data_complete(&self, result: i32) -> i32 {
        if result >= OK {
            let input = self.input_buffer.borrow().slice(..result as usize);
            *self.drainable_input_buffer.borrow_mut() = DrainableIOBuffer::new(input);
            self.next_state.set(State::FilterData);
        }
        if result <= OK {
            self.upstream_end_reached.set(true);
        }
        result
    }

    fn do_filter_data(&self) -> i32 {
        let output = self.output_buffer.borrow().clone();
        let input = self.drainable_input_buffer.borrow().data();
        let (consumed_bytes, bytes_output) = output.with_mut(|output| {
            input.with(|input| {
                self.decoder.borrow_mut().filter_data(
                    output,
                    input,
                    self.upstream_end_reached.get(),
                )
            })
        });
        if consumed_bytes > 0 {
            self.drainable_input_buffer
                .borrow_mut()
                .did_consume(consumed_bytes as i32);
        }
        let bytes_output = match bytes_output {
            Ok(bytes_output) => bytes_output,
            Err(err) => return err,
        };
        if bytes_output != 0 {
            return bytes_output as i32;
        }
        if self.need_more_data() {
            self.next_state.set(State::ReadData);
        }
        0
    }

    fn need_more_data(&self) -> bool {
        !self.upstream_end_reached.get()
    }
}

/// The entries of kEncodingMap in the order used by MakeFixedFlatMap.
const ENCODING_MAP: [(&[u8], SourceStreamType); 6] = [
    (b"", SourceStreamType::None),
    (b"br", SourceStreamType::Brotli),
    (b"deflate", SourceStreamType::Deflate),
    (b"gzip", SourceStreamType::Gzip),
    (b"x-gzip", SourceStreamType::Gzip),
    (b"zstd", SourceStreamType::Zstd),
];

fn parse_encoding_type(encoding: &[u8]) -> SourceStreamType {
    let lower_encoding = base::lower_ascii(encoding);
    match ENCODING_MAP.binary_search_by(|(name, _)| (*name).cmp(&lower_encoding[..])) {
        Ok(encoding_type) => ENCODING_MAP[encoding_type].1,
        Err(_) => SourceStreamType::Unknown,
    }
}

/// The part of net::HttpResponseHeaders that GetContentEncodingTypes needs.
pub trait ResponseHeaders {
    /// Go: `EnumerateHeader(iter *int, name string) (string, bool)`.
    /// Enumeration starts with `*iter == 0`.
    fn enumerate_header(&self, iter: &mut usize, name: &str) -> Option<Vec<u8>>;
}

pub fn get_content_encoding_types(headers: &dyn ResponseHeaders) -> Vec<SourceStreamType> {
    let mut types = Vec::new();
    let mut iter = 0;
    while let Some(typ) = headers.enumerate_header(&mut iter, "Content-Encoding") {
        let source_type = parse_encoding_type(&typ);
        match source_type {
            SourceStreamType::Brotli
            | SourceStreamType::Deflate
            | SourceStreamType::Gzip
            | SourceStreamType::Zstd => types.push(source_type),
            SourceStreamType::None => return Vec::new(),
            SourceStreamType::Unknown => return Vec::new(),
        }
    }
    types
}

/// Returns None when `types` contains None or Unknown.
pub fn create_decoding_source_stream(
    upstream: Rc<dyn SourceStream>,
    types: &[SourceStreamType],
) -> Option<Rc<dyn SourceStream>> {
    let mut upstream = upstream;
    for &typ in types.iter().rev() {
        let downstream = match typ {
            SourceStreamType::Brotli => create_brotli_source_stream(upstream),
            SourceStreamType::Gzip | SourceStreamType::Deflate => {
                create_gzip_source_stream(upstream, typ)
            }
            SourceStreamType::Zstd => create_zstd_source_stream(upstream),
            SourceStreamType::None | SourceStreamType::Unknown => return None,
        };
        upstream = downstream;
    }
    Some(upstream)
}
