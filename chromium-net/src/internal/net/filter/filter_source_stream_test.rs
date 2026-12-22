// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of internal/net/filter/filter_source_stream_test.go in naiveproxy-go e610e492.

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::rc::Rc;

use sha2::{Digest, Sha256};

use super::*;
use crate::internal::net::base::{
    CompletionOnceCallback, IOBuffer, ERR_CONTENT_DECODING_FAILED, ERR_FAILED, ERR_IO_PENDING, OK,
};

/// Go: `codec.Trial`.
struct Trial {
    src: Vec<u8>,
    typ: SourceStreamType,
    chunk: usize,
    space: usize,
}

fn new_test_filter(typ: SourceStreamType) -> Rc<FilterSourceStream> {
    let upstream = ChunkReader::new(&[], 0, OK);
    match typ {
        SourceStreamType::Brotli => create_brotli_source_stream(upstream),
        SourceStreamType::Zstd => create_zstd_source_stream(upstream),
        _ => create_gzip_source_stream(upstream, typ),
    }
}

/// Go: `codec.Compare` without a reference program, which TestFilters needs
/// only to regenerate the digest.
fn compare(trials: &[Trial]) -> String {
    let mut hash = Sha256::new();
    for x in trials {
        trace(x, &mut |record| hash.update(record));
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn trace(x: &Trial, write: &mut dyn FnMut(&[u8])) {
    let filter = new_test_filter(x.typ);
    let mut decoder = filter.decoder.borrow_mut();
    let mut dst = vec![0; x.space];
    let mut pos = 0;
    let mut total = 0;
    loop {
        let end = (pos + x.chunk).min(x.src.len());
        let src = &x.src[pos..end];
        let (n, result) = decoder.filter_data(&mut dst, src, src.is_empty());
        let (code, w) = match result {
            Ok(w) => (0, w),
            Err(code) => (code, 0),
        };
        assert!(n <= end - pos && w <= dst.len(), "{n} {w} out of range");
        let mut record = Vec::new();
        record.extend_from_slice(&code.to_le_bytes());
        record.extend_from_slice(&(n as u32).to_le_bytes());
        record.extend_from_slice(&(w as u32).to_le_bytes());
        record.extend_from_slice(&dst[..w]);
        write(&record);
        pos += n;
        total += w;
        if code != 0 || n == 0 && w == 0 {
            return;
        }
        assert!(total <= 32 << 20, "oversized trace");
    }
}

fn body() -> Vec<u8> {
    b"<html><head><link rel='stylesheet' href='/site.css'><script src='scripts/site.js'></script></head><body>Hello world</body></html>"
        .repeat(78)
}

/// Go: `codec.Encode` without a reference program.
fn samples(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut result = Vec::new();
    while !b.is_empty() {
        let n = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
        result.push(b[4..4 + n].to_vec());
        b = &b[4 + n..];
    }
    result
}

fn fixtures() -> Vec<Vec<u8>> {
    let mut result = samples(include_bytes!("testdata/deflate.bin"));
    assert_eq!(result.len(), 3);
    result.extend(samples(include_bytes!("testdata/zstd.bin")));
    assert_eq!(result.len(), 4);
    result.extend(samples(include_bytes!("testdata/brotli.bin")));
    assert_eq!(result.len(), 6);
    result
}

fn gzip_fields(b: &[u8], flags: u8) -> Vec<u8> {
    let mut result = b[..10].to_vec();
    result[3] = flags;
    if flags & 4 != 0 {
        result.extend_from_slice(&[3, 0, 11, 22, 33]);
    }
    if flags & 8 != 0 {
        result.extend_from_slice(b"abc.txt\0");
    }
    if flags & 16 != 0 {
        result.extend_from_slice(b"a comment\0");
    }
    if flags & 2 != 0 {
        result.extend_from_slice(&[0x20, 0x10]);
    }
    result.extend_from_slice(&b[10..]);
    result
}

fn filter_trials() -> Vec<Trial> {
    let inputs = fixtures();
    let mut trials = Vec::new();
    let mut add = |src: Vec<u8>, typ, chunk, space| {
        trials.push(Trial {
            src,
            typ,
            chunk,
            space,
        })
    };
    let types = [
        SourceStreamType::Gzip,
        SourceStreamType::Deflate,
        SourceStreamType::Deflate,
        SourceStreamType::Zstd,
        SourceStreamType::Brotli,
    ];
    for (src, typ) in inputs.iter().zip(types) {
        for (chunk, space) in [
            (1, 53),
            (2, 16),
            (3, 997),
            (5, 80),
            (19, 13),
            (211, 321),
            (65536, 65536),
        ] {
            add(src.clone(), typ, chunk, space);
            add([&src[..], b"tail"].concat(), typ, chunk, space);
            add([&src[..], src].concat(), typ, chunk, space);
        }
        for j in (0..src.len()).step_by(src.len() / 39 + 1) {
            let mut a = src.clone();
            a[j] ^= 1 << (j & 7);
            add(a, typ, 7, 512);
            add(src[..j].to_vec(), typ, 19, 121);
        }
    }
    for i in 0..256 {
        add(
            gzip_fields(&inputs[0], i as u8),
            SourceStreamType::Gzip,
            1 + i % 18,
            222,
        );
    }
    add(
        vec![0x28, 0xb5, 0x2f, 0xfd, 0, 0x70],
        SourceStreamType::Zstd,
        99,
        32,
    );
    trials
}

#[test]
fn test_filters() {
    assert_eq!(
        compare(&filter_trials()),
        "fd034e34badceff9f1d8ed0cb52dd50f17aa0b2096dd1b06e43f263693302015"
    );
}

struct ChunkReader {
    b: RefCell<Vec<u8>>,
    chunk: usize,
    err: i32,
}

impl ChunkReader {
    fn new(b: &[u8], chunk: usize, err: i32) -> Rc<ChunkReader> {
        Rc::new(ChunkReader {
            b: RefCell::new(b.to_vec()),
            chunk,
            err,
        })
    }
}

impl SourceStream for ChunkReader {
    fn read_data(&self, dst: IOBuffer, _callback: CompletionOnceCallback) -> i32 {
        let mut b = self.b.borrow_mut();
        let n = dst.slice(..dst.len().min(self.chunk)).copy_from(&b);
        b.drain(..n);
        if n == 0 {
            return self.err;
        }
        n as i32
    }
}

/// Go: `io.ReadAll(streamReader{r})`. Returns the final result as well.
fn read_all(r: &dyn SourceStream) -> (Vec<u8>, i32) {
    let mut out = Vec::new();
    let dest = IOBuffer::new(512);
    loop {
        let rv = r.read_data(dest.clone(), Box::new(|_| panic!("unexpected callback")));
        if rv <= 0 {
            return (out, rv);
        }
        out.extend_from_slice(&dest.slice(..rv as usize).to_vec());
    }
}

struct EncodingHeaders(&'static [&'static str]);

impl ResponseHeaders for EncodingHeaders {
    fn enumerate_header(&self, iter: &mut usize, name: &str) -> Option<Vec<u8>> {
        if name != "Content-Encoding" || *iter >= self.0.len() {
            return None;
        }
        let value = self.0[*iter];
        *iter += 1;
        Some(value.as_bytes().to_vec())
    }
}

#[test]
fn test_decoding_source() {
    let inputs = fixtures();
    let body = body();
    let headers: [&[&str]; 6] = [
        &["GZip"],
        &["deflate"],
        &["Deflate"],
        &["Zstd"],
        &["BR"],
        &["x-gzip", "br"],
    ];
    for (input, types) in inputs.iter().zip(headers) {
        for step in [1, 2, 30, 65536] {
            let src = ChunkReader::new(input, step, OK);
            let types = get_content_encoding_types(&EncodingHeaders(types));
            let r = create_decoding_source_stream(src, &types).unwrap();
            let (out, rv) = read_all(&*r);
            assert!(
                rv == OK && out == body,
                "{types:?} step={step} length={} rv={rv}",
                out.len()
            );
        }
    }
    let headers: [&[&str]; 4] = [
        &["identity"],
        &["br", ""],
        &["gzip", "snappy"],
        &["br, gzip"],
    ];
    for types in headers {
        assert!(
            get_content_encoding_types(&EncodingHeaders(types)).is_empty(),
            "{types:?}"
        );
    }
    let src = ChunkReader::new(&inputs[0], 999, ERR_FAILED);
    let r = create_decoding_source_stream(src, &[SourceStreamType::Gzip]).unwrap();
    let (dst, rv) = read_all(&*r);
    assert_eq!(rv, ERR_FAILED, "upstream error lost");
    assert_eq!(dst, body);
}

// The tests below are not in the Go package. They cover what is new here: the
// callback path, and the stream layers on top of the decoder crates, for which
// the fixtures are too small.

/// Leaves every read pending until `complete` is called.
struct PendingReader {
    b: Rc<ChunkReader>,
    pending: RefCell<Option<(IOBuffer, CompletionOnceCallback)>>,
}

impl SourceStream for PendingReader {
    fn read_data(&self, dst: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        assert!(self.pending.replace(Some((dst, callback))).is_none());
        ERR_IO_PENDING
    }
}

impl PendingReader {
    fn complete(&self) {
        let (dst, callback) = self.pending.take().unwrap();
        callback(
            self.b
                .read_data(dst, Box::new(|_| panic!("unexpected callback"))),
        );
    }
}

#[test]
fn test_pending_reads() {
    let inputs = fixtures();
    let src = Rc::new(PendingReader {
        b: ChunkReader::new(&inputs[5], 30, OK),
        pending: RefCell::default(),
    });
    let types = [SourceStreamType::Gzip, SourceStreamType::Brotli];
    let r = create_decoding_source_stream(src.clone(), &types).unwrap();
    let dest = IOBuffer::new(1000);
    let mut out = Vec::new();
    loop {
        let result = Rc::new(Cell::new(None));
        let callback_result = result.clone();
        let mut rv = r.read_data(
            dest.clone(),
            Box::new(move |rv| callback_result.set(Some(rv))),
        );
        while rv == ERR_IO_PENDING {
            assert_eq!(result.get(), None);
            src.complete();
            rv = result.get().unwrap_or(ERR_IO_PENDING);
        }
        if rv <= 0 {
            assert_eq!(rv, OK);
            break;
        }
        out.extend_from_slice(&dest.slice(..rv as usize).to_vec());
    }
    assert!(out == body());

    // Deleting the filter cancels the callback.
    let src = Rc::new(PendingReader {
        b: ChunkReader::new(&inputs[0], 30, OK),
        pending: RefCell::default(),
    });
    let r = create_decoding_source_stream(src.clone(), &[SourceStreamType::Gzip]).unwrap();
    assert_eq!(
        r.read_data(dest, Box::new(|_| panic!("called back"))),
        ERR_IO_PENDING
    );
    drop(r);
    src.complete();
}

#[test]
fn test_large_bodies() {
    // Repeats at all distances, and a part that does not compress.
    let mut x = 1u32;
    let mut next = || {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        (x >> 16) as usize
    };
    let mut body = Vec::new();
    while body.len() < 700_000 {
        let n = 1 + next() % 300;
        if body.len() < 100_000 || next() % 8 == 0 {
            body.extend((0..n).map(|_| next() as u8));
        } else {
            let start = body.len() - n - (next() << 4 | next() & 15) % (body.len() - n);
            body.extend_from_within(start..start + n);
        }
    }

    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&body).unwrap();
    let mut stored = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::none());
    stored.write_all(&body).unwrap();
    let zstd = |level| ruzstd::encoding::compress_to_vec(&body[..], level);
    let mut corrupt = zstd(ruzstd::encoding::CompressionLevel::Fastest);
    let checksum = corrupt.len() - 1;
    corrupt[checksum] ^= 1;
    for (input, typ, want) in [
        (gzip.finish().unwrap(), SourceStreamType::Gzip, OK),
        (stored.finish().unwrap(), SourceStreamType::Deflate, OK),
        (
            zstd(ruzstd::encoding::CompressionLevel::Uncompressed),
            SourceStreamType::Zstd,
            OK,
        ),
        (
            zstd(ruzstd::encoding::CompressionLevel::Fastest),
            SourceStreamType::Zstd,
            OK,
        ),
        (corrupt, SourceStreamType::Zstd, ERR_CONTENT_DECODING_FAILED),
    ] {
        for step in [1009, 65536] {
            let src = ChunkReader::new(&input, step, OK);
            let r = create_decoding_source_stream(src, &[typ]).unwrap();
            let (out, rv) = read_all(&*r);
            assert_eq!(rv, want, "{typ:?} step={step}");
            // The read that fails does not deliver what it has decoded.
            assert!(
                if rv == OK {
                    out == body
                } else {
                    body.starts_with(&out)
                },
                "{typ:?} step={step} length={}",
                out.len()
            );
        }
    }
}
