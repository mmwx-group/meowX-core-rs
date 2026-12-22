// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/filter/gzip_header.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

const GZIP_HEADER_BYTES: [u8; 2] = [0x1f, 0x8b];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HeaderStatus {
    IncompleteHeader,
    CompleteHeader,
    InvalidHeader,
}

const FLAG_FHCRC: u8 = 2;
const FLAG_FEXTRA: u8 = 4;
const FLAG_FNAME: u8 = 8;
const FLAG_FCOMMENT: u8 = 16;

const IN_HEADER_ID1: u8 = 0;
const IN_HEADER_ID2: u8 = 1;
const IN_HEADER_CM: u8 = 2;
const IN_HEADER_FLG: u8 = 3;
const IN_HEADER_MTIME_BYTE0: u8 = 4;
const IN_HEADER_MTIME_BYTE1: u8 = 5;
const IN_HEADER_MTIME_BYTE2: u8 = 6;
const IN_HEADER_MTIME_BYTE3: u8 = 7;
const IN_HEADER_XFL: u8 = 8;
const IN_HEADER_OS: u8 = 9;
const IN_XLEN_BYTE0: u8 = 10;
const IN_XLEN_BYTE1: u8 = 11;
const IN_FEXTRA: u8 = 12;
const IN_FNAME: u8 = 13;
const IN_FCOMMENT: u8 = 14;
const IN_FHCRC_BYTE0: u8 = 15;
const IN_FHCRC_BYTE1: u8 = 16;
const IN_DONE: u8 = 17;

#[derive(Default)]
pub(super) struct GzipHeader {
    state: u8,
    flags: u8,
    extra_length: u16,
}

impl GzipHeader {
    pub(super) fn reset(&mut self) {
        self.state = IN_HEADER_ID1;
        self.flags = 0;
        self.extra_length = 0;
    }

    /// Returns the status and, for a complete header, the offset in `inbuf`
    /// of the first byte after it.
    pub(super) fn read_more(&mut self, inbuf: &[u8]) -> (HeaderStatus, usize) {
        let mut pos = 0;
        while pos < inbuf.len() {
            match self.state {
                IN_HEADER_ID1 => {
                    if inbuf[pos] != GZIP_HEADER_BYTES[0] {
                        return (HeaderStatus::InvalidHeader, 0);
                    }
                    pos += 1;
                    self.state += 1;
                }
                IN_HEADER_ID2 => {
                    if inbuf[pos] != GZIP_HEADER_BYTES[1] {
                        return (HeaderStatus::InvalidHeader, 0);
                    }
                    pos += 1;
                    self.state += 1;
                }
                IN_HEADER_CM => {
                    if inbuf[pos] != 8 {
                        return (HeaderStatus::InvalidHeader, 0);
                    }
                    pos += 1;
                    self.state += 1;
                }
                IN_HEADER_FLG => {
                    self.flags =
                        inbuf[pos] & (FLAG_FHCRC | FLAG_FEXTRA | FLAG_FNAME | FLAG_FCOMMENT);
                    pos += 1;
                    self.state += 1;
                }
                IN_HEADER_MTIME_BYTE0
                | IN_HEADER_MTIME_BYTE1
                | IN_HEADER_MTIME_BYTE2
                | IN_HEADER_MTIME_BYTE3
                | IN_HEADER_XFL
                | IN_HEADER_OS => {
                    pos += 1;
                    self.state += 1;
                }
                IN_XLEN_BYTE0 => {
                    if self.flags & FLAG_FEXTRA == 0 {
                        self.state = IN_FNAME;
                        continue;
                    }
                    self.extra_length = u16::from(inbuf[pos]);
                    pos += 1;
                    self.state += 1;
                }
                IN_XLEN_BYTE1 | IN_FEXTRA => {
                    if self.state == IN_XLEN_BYTE1 {
                        self.extra_length += u16::from(inbuf[pos]) << 8;
                        pos += 1;
                        self.state += 1;
                        // Fall through to IN_FEXTRA.
                    }
                    let mut num_extra_bytes = usize::from(self.extra_length);
                    if num_extra_bytes > inbuf.len() - pos {
                        num_extra_bytes = inbuf.len() - pos;
                    }
                    pos += num_extra_bytes;
                    self.extra_length -= num_extra_bytes as u16;
                    if self.extra_length == 0 {
                        self.state = IN_FNAME;
                        self.flags &= !FLAG_FEXTRA;
                    }
                }
                IN_FNAME => {
                    if self.flags & FLAG_FNAME == 0 {
                        self.state = IN_FCOMMENT;
                        continue;
                    }
                    let Some(n) = inbuf[pos..].iter().position(|&c| c == 0) else {
                        pos = inbuf.len();
                        continue;
                    };
                    pos += n + 1;
                    self.flags &= !FLAG_FNAME;
                    self.state = IN_FCOMMENT;
                }
                IN_FCOMMENT => {
                    if self.flags & FLAG_FCOMMENT == 0 {
                        self.state = IN_FHCRC_BYTE0;
                        continue;
                    }
                    let Some(n) = inbuf[pos..].iter().position(|&c| c == 0) else {
                        pos = inbuf.len();
                        continue;
                    };
                    pos += n + 1;
                    self.flags &= !FLAG_FCOMMENT;
                    self.state = IN_FHCRC_BYTE0;
                }
                IN_FHCRC_BYTE0 => {
                    if self.flags & FLAG_FHCRC == 0 {
                        self.state = IN_DONE;
                        continue;
                    }
                    pos += 1;
                    self.state += 1;
                }
                IN_FHCRC_BYTE1 => {
                    pos += 1;
                    self.flags &= !FLAG_FHCRC;
                    self.state += 1;
                }
                IN_DONE => return (HeaderStatus::CompleteHeader, pos),
                _ => unreachable!("bad gzip header state {}", self.state),
            }
        }
        if self.state > IN_HEADER_OS && self.flags == 0 {
            return (HeaderStatus::CompleteHeader, pos);
        }
        (HeaderStatus::IncompleteHeader, 0)
    }
}
