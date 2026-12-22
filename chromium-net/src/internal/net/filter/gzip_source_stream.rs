// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/filter/gzip_source_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::mem;
use std::rc::Rc;

use flate2::{Decompress, FlushDecompress, Status};

use super::*;
use crate::internal::net::base::{NetError, ERR_CONTENT_DECODING_FAILED};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputState {
    Start,
    GzipHeader,
    SniffingDeflateHeader,
    ReplayData,
    CompressedBody,
    GzipFooter,
    IgnoringExtraBytes,
}

const MAX_ZLIB_HEADER_SNIFF_BYTES: usize = 1000;

struct GzipSourceStream {
    typ: SourceStreamType,
    zlib_stream: ZlibStream,
    replay_data: Vec<u8>,
    gzip_header: GzipHeader,
    gzip_footer_bytes_left: usize,
    input_state: InputState,
    replay_state: InputState,
}

pub(super) fn create_gzip_source_stream(
    upstream: Rc<dyn SourceStream>,
    typ: SourceStreamType,
) -> Rc<FilterSourceStream> {
    let mut source = GzipSourceStream {
        typ,
        // Raw deflate for gzip, whose framing is handled here, and a zlib
        // wrapper for deflate.
        zlib_stream: ZlibStream::new(typ != SourceStreamType::Gzip),
        replay_data: Vec::new(),
        gzip_header: GzipHeader::default(),
        gzip_footer_bytes_left: 0,
        input_state: InputState::Start,
        replay_state: InputState::CompressedBody,
    };
    source.gzip_header.reset();
    FilterSourceStream::new(upstream, Box::new(source))
}

impl Decoder for GzipSourceStream {
    fn filter_data(
        &mut self,
        output_buffer: &mut [u8],
        input_buffer: &[u8],
        upstream_end_reached: bool,
    ) -> (usize, Result<usize, NetError>) {
        let mut input_data = input_buffer;
        let mut bytes_out = 0;
        while !input_data.is_empty() && bytes_out < output_buffer.len() {
            let state = self.input_state;
            match state {
                InputState::Start => {
                    if self.typ == SourceStreamType::Deflate {
                        self.input_state = InputState::SniffingDeflateHeader;
                        continue;
                    }
                    self.input_state = InputState::GzipHeader;
                }

                InputState::GzipHeader => {
                    const GZIP_FOOTER_BYTES: usize = 8;
                    let (status, header_end) = self.gzip_header.read_more(input_data);
                    match status {
                        HeaderStatus::IncompleteHeader => {
                            input_data = &input_data[input_data.len()..];
                        }
                        HeaderStatus::CompleteHeader => {
                            self.gzip_footer_bytes_left = GZIP_FOOTER_BYTES;
                            input_data = &input_data[header_end..];
                            self.input_state = InputState::CompressedBody;
                        }
                        HeaderStatus::InvalidHeader => {
                            return (0, Err(ERR_CONTENT_DECODING_FAILED));
                        }
                    }
                }

                InputState::SniffingDeflateHeader => {
                    let (bytes_used, n, ret) = self.zlib_stream.inflate(input_data, output_buffer);
                    if ret != ZlibResult::StreamEnd && ret != ZlibResult::Ok {
                        if !self.insert_zlib_header() {
                            return (0, Err(ERR_CONTENT_DECODING_FAILED));
                        }
                        self.input_state = InputState::ReplayData;
                        continue;
                    }
                    bytes_out = n;
                    if bytes_out > 0
                        || bytes_used + self.replay_data.len() >= MAX_ZLIB_HEADER_SNIFF_BYTES
                        || ret == ZlibResult::StreamEnd
                    {
                        self.replay_data = Vec::new();
                        if ret == ZlibResult::StreamEnd {
                            self.input_state = InputState::GzipFooter;
                        } else {
                            self.input_state = InputState::CompressedBody;
                        }
                    } else {
                        self.replay_data
                            .extend_from_slice(&input_data[..bytes_used]);
                    }
                    input_data = &input_data[bytes_used..];
                }

                InputState::ReplayData => {
                    if self.replay_data.is_empty() {
                        self.input_state = self.replay_state;
                        continue;
                    }
                    self.input_state = self.replay_state;
                    // Only SniffingDeflateHeader, which is over, writes to
                    // replay_data, so it can be moved out for the recursion.
                    let mut replay_data = mem::take(&mut self.replay_data);
                    let (bytes_used, result) =
                        self.filter_data(output_buffer, &replay_data, upstream_end_reached);
                    replay_data.drain(..bytes_used);
                    self.replay_data = replay_data;
                    self.replay_state = self.input_state;
                    self.input_state = InputState::ReplayData;
                    if result != Ok(0) {
                        return (0, result);
                    }
                }

                InputState::CompressedBody => {
                    let (bytes_used, n, ret) = self.zlib_stream.inflate(input_data, output_buffer);
                    if ret != ZlibResult::StreamEnd && ret != ZlibResult::Ok {
                        return (0, Err(ERR_CONTENT_DECODING_FAILED));
                    }
                    bytes_out = n;
                    input_data = &input_data[bytes_used..];
                    if ret == ZlibResult::StreamEnd {
                        self.input_state = InputState::GzipFooter;
                    }
                }

                InputState::GzipFooter => {
                    let mut to_read = self.gzip_footer_bytes_left;
                    if to_read > input_data.len() {
                        to_read = input_data.len();
                    }
                    self.gzip_footer_bytes_left -= to_read;
                    input_data = &input_data[to_read..];
                    if self.gzip_footer_bytes_left == 0 {
                        self.input_state = InputState::IgnoringExtraBytes;
                    }
                }

                InputState::IgnoringExtraBytes => {
                    input_data = &input_data[input_data.len()..];
                }
            }
        }
        (input_buffer.len() - input_data.len(), Ok(bytes_out))
    }
}

impl GzipSourceStream {
    fn insert_zlib_header(&mut self) -> bool {
        const DUMMY_HEADER: [u8; 2] = [0x78, 0x01];
        let mut dummy_output = [0; 4];
        self.zlib_stream.reset();
        let (_, _, ret) = self.zlib_stream.inflate(&DUMMY_HEADER, &mut dummy_output);
        ret == ZlibResult::Ok
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZlibResult {
    Ok,
    StreamEnd,
    /// Z_DATA_ERROR or Z_NEED_DICT, which net/filter treats alike.
    Error,
}

/// The z_stream of the C++ code, on top of flate2.
///
/// The filter hands input that inflate() left over to the next call, so it
/// matters where inflate() stops: right after the first symbol that no longer
/// fits in the output, with less than one byte of input buffered. flate2's
/// decoders read ahead instead (miniz_oxide fills its own 32 KB window
/// first), so near the end of the output this feeds them one byte at a time
/// and keeps the output that does not fit, as zlib keeps an unfinished match.
struct ZlibStream {
    inflate: Decompress,
    zlib_header: bool,
    /// Finds matches that reach back beyond the start of the output. zlib
    /// rejects them, miniz_oxide copies the zeros that its window starts out
    /// with. This decodes the same blocks after a window full of other bytes,
    /// so that the output differs. Gone once the real output fills a window.
    witness: Option<Decompress>,
    /// Output for the next calls. Not empty only if the last output buffer
    /// was filled.
    pending: Vec<u8>,
    scratch: Box<[u8]>,
    /// How decoding ended, to be reported once `pending` is empty.
    end: Option<ZlibResult>,
    /// The first byte of the next input has been decoded already.
    ahead: bool,
}

const WINDOW_SIZE: usize = 1 << 15;
const MAX_MATCH: usize = 258;
/// Eight bits are at most four matches.
const MAX_OUTPUT_PER_BYTE: usize = 4 * MAX_MATCH;
const MAX_FEED: usize = 32;
/// The most output that MAX_FEED bytes, and a match that earlier ones began,
/// can have.
const SCRATCH_SIZE: usize = MAX_FEED * MAX_OUTPUT_PER_BYTE + MAX_MATCH;
const ZLIB_HEADER_SIZE: u64 = 2;

impl ZlibStream {
    fn new(zlib_header: bool) -> ZlibStream {
        ZlibStream {
            inflate: Decompress::new(zlib_header),
            zlib_header,
            witness: Some(new_witness()),
            pending: Vec::new(),
            scratch: vec![0; SCRATCH_SIZE].into(),
            end: None,
            ahead: false,
        }
    }

    /// inflateReset.
    fn reset(&mut self) {
        *self = ZlibStream::new(self.zlib_header);
    }

    /// inflate(Z_NO_FLUSH). Returns the bytes used and written.
    fn inflate(&mut self, input: &[u8], output: &mut [u8]) -> (usize, usize, ZlibResult) {
        let mut used = usize::from(mem::take(&mut self.ahead));
        while self.end.is_none() && self.pending.len() <= output.len() && used < input.len() {
            let room = output.len() - self.pending.len();
            // As many bytes as cannot exceed the output, or else one.
            let feed = (room.saturating_sub(MAX_MATCH) / MAX_OUTPUT_PER_BYTE).clamp(1, MAX_FEED);
            let feed = feed.min(input.len() - used);
            used += self.decode(&input[used..used + feed]);
            // In a stored block zlib does not take a byte that it has no room
            // for. A Huffman code for the same byte is indistinguishable here,
            // and presenting its last byte again makes no difference.
            if room == 0
                && self.pending.len() == output.len() + 1
                && self.pending.last() == Some(&input[used - 1])
                && self.end != Some(ZlibResult::Error)
            {
                used -= 1;
                self.ahead = true;
            }
        }
        let written = self.pending.len().min(output.len());
        output[..written].copy_from_slice(&self.pending[..written]);
        self.pending.drain(..written);
        match self.end {
            Some(end) if self.pending.is_empty() => (used, written, end),
            _ => (used, written, ZlibResult::Ok),
        }
    }

    /// Appends all the output that `input` completes to `pending`. Returns the
    /// bytes used, which is all of them unless the stream ends.
    fn decode(&mut self, input: &[u8]) -> usize {
        // The witness starts after the zlib header.
        let header_left = match self.zlib_header {
            true => ZLIB_HEADER_SIZE.saturating_sub(self.inflate.total_in()) as usize,
            false => 0,
        };
        let start = self.pending.len();
        let (used, end) = decode(
            &mut self.inflate,
            input,
            &mut self.scratch,
            &mut self.pending,
        );
        self.end = end;
        if let Some(witness) = &mut self.witness {
            let mut output = Vec::new();
            let input = input.get(header_left..).unwrap_or_default();
            decode(witness, input, &mut self.scratch, &mut output);
            let decoded = &self.pending[start..];
            if let Some(n) = decoded.iter().zip(&output).position(|(a, b)| a != b) {
                // zlib gets to the bad match only when there is room for it.
                // One byte left in `pending` puts the error off likewise.
                self.pending.truncate(start + n + 1);
                self.end = Some(ZlibResult::Error);
            }
            if self.inflate.total_out() >= WINDOW_SIZE as u64 {
                self.witness = None;
            }
        }
        used
    }
}

/// A raw deflate decoder with a window full of 0xff.
fn new_witness() -> Decompress {
    // One stored block that is not the last: LEN and its complement.
    const HEADER: [u8; 5] = [0, 0x00, 0x80, 0xff, 0x7f];
    let mut inflate = Decompress::new(false);
    let mut scratch = vec![0; WINDOW_SIZE];
    decode(&mut inflate, &HEADER, &mut scratch, &mut Vec::new());
    decode(
        &mut inflate,
        &[0xff; WINDOW_SIZE],
        &mut scratch,
        &mut Vec::new(),
    );
    inflate
}

/// Runs `inflate` until it has used all of `input` and has no more output.
/// Returns the bytes used and how the stream ended if it did. `scratch` has to
/// have room for all the output, or else an error costs some of it.
fn decode(
    inflate: &mut Decompress,
    input: &[u8],
    scratch: &mut [u8],
    out: &mut Vec<u8>,
) -> (usize, Option<ZlibResult>) {
    let mut pos = 0;
    loop {
        let total_in = inflate.total_in();
        let total_out = inflate.total_out();
        let result = inflate.decompress(&input[pos..], scratch, FlushDecompress::None);
        let used = (inflate.total_in() - total_in) as usize;
        let written = (inflate.total_out() - total_out) as usize;
        pos += used;
        out.extend_from_slice(&scratch[..written]);
        match result {
            Ok(Status::StreamEnd) => return (pos, Some(ZlibResult::StreamEnd)),
            Err(_) => return (pos, Some(ZlibResult::Error)),
            // The decoder may stop where its window wraps around, so ask
            // until there is nothing more.
            Ok(_) if used == 0 && written == 0 => return (pos, None),
            Ok(_) => {}
        }
    }
}
