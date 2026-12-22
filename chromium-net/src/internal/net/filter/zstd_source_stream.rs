// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/filter/zstd_source_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::io::{self, Read, Write};
use std::mem;
use std::rc::Rc;

use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use super::*;
use crate::internal::net::base::{
    NetError, ERR_CONTENT_DECODING_FAILED, ERR_ZSTD_WINDOW_SIZE_TOO_BIG,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZstdDecodingStatus {
    DecodingInProgress,
    EndOfFrame,
    DecodingError,
}

struct ZstdSourceStream {
    dctx: DStream,
    decoding_status: ZstdDecodingStatus,
    consumed_bytes: usize,
    produced_bytes: usize,
}

pub(super) fn create_zstd_source_stream(upstream: Rc<dyn SourceStream>) -> Rc<FilterSourceStream> {
    // Without an external dictionary Chromium sets ZSTD_d_windowLogMax to 23.
    const WINDOW_LOG_MAX: u32 = 23;
    let source = ZstdSourceStream {
        dctx: DStream::new(1 << WINDOW_LOG_MAX),
        decoding_status: ZstdDecodingStatus::DecodingInProgress,
        consumed_bytes: 0,
        produced_bytes: 0,
    };
    FilterSourceStream::new(upstream, Box::new(source))
}

impl Decoder for ZstdSourceStream {
    fn filter_data(
        &mut self,
        output: &mut [u8],
        input: &[u8],
        upstream_end_reached: bool,
    ) -> (usize, Result<usize, NetError>) {
        let mut input_pos = 0;
        let mut output_pos = 0;
        let result = loop {
            let prev_input_pos = input_pos;
            let (used, written, result) = self
                .dctx
                .decompress_stream(&input[input_pos..], &mut output[output_pos..]);
            input_pos += used;
            output_pos += written;
            if result.is_err() {
                break result;
            }
            if input_pos == prev_input_pos && output_pos == 0 {
                break result;
            }
            if output_pos != 0 || input_pos >= input.len() {
                break result;
            }
        };
        self.produced_bytes += output_pos;
        self.consumed_bytes += input_pos;
        let end_of_frame = match result {
            Ok(end_of_frame) => end_of_frame,
            Err(err) => {
                self.decoding_status = ZstdDecodingStatus::DecodingError;
                if err == ZstdError::WindowTooLarge {
                    return (input_pos, Err(ERR_ZSTD_WINDOW_SIZE_TOO_BIG));
                }
                return (input_pos, Err(ERR_CONTENT_DECODING_FAILED));
            }
        };
        if output_pos == 0 && input_pos < input.len() {
            self.decoding_status = ZstdDecodingStatus::DecodingError;
            return (input_pos, Err(ERR_CONTENT_DECODING_FAILED));
        }
        if input_pos < input.len() {
            return (input_pos, Ok(output_pos));
        }
        if !end_of_frame {
            if upstream_end_reached {
                self.decoding_status = ZstdDecodingStatus::DecodingError;
            }
        } else {
            self.decoding_status = ZstdDecodingStatus::EndOfFrame;
        }
        (input_pos, Ok(output_pos))
    }
}

// The rest stands in for ZSTD_DStream. ruzstd decodes the blocks, but it needs
// each of them in one piece, and it holds back the last window of output until
// the frame ends. ZSTD_decompressStream takes any amount of input and hands
// over each block as soon as it is decoded. The framing below is that of
// third_party/zstd/src/lib/decompress/zstd_decompress.c
// (naiveproxy-go: internal/zstd), so that sizes, errors and the window limit
// come out the same.

const MAGIC_NUMBER: u32 = 0xfd2f_b528;
const MAGIC_SKIPPABLE_START: u32 = 0x184d_2a50;
const MAGIC_SKIPPABLE_MASK: u32 = 0xffff_fff0;
const MIN_INPUT_SIZE: usize = 5;
const FRAME_HEADER_SIZE_MAX: usize = 18;
const SKIPPABLE_HEADER_SIZE: usize = 8;
const FRAME_ID_SIZE: usize = 4;
const BLOCK_HEADER_SIZE: usize = 3;
const CHECKSUM_SIZE: usize = 4;
const BLOCK_SIZE_MAX: usize = 1 << 17;
const WINDOW_LOG_ABSOLUTE_MIN: u8 = 10;
const WINDOW_LOG_MAX: u8 = 31;
const NO_FORWARD_PROGRESS_MAX: u32 = 16;
const WILDCOPY_OVERLENGTH: u64 = 32;
const FCS_FIELD_SIZE: [usize; 4] = [0, 2, 4, 8];
const DID_FIELD_SIZE: [usize; 4] = [0, 1, 2, 4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZstdError {
    WindowTooLarge,
    /// All the ZSTD_ErrorCodes that ZstdSourceStream does not tell apart.
    Other,
}

#[derive(Clone, Default)]
struct FrameHeader {
    /// None is ZSTD_CONTENTSIZE_UNKNOWN.
    frame_content_size: Option<u64>,
    window_size: u64,
    block_size_max: usize,
    skippable: bool,
    header_size: usize,
    dict_id: u32,
    checksum_flag: bool,
}

fn read_le32(src: &[u8]) -> u32 {
    u32::from_le_bytes([src[0], src[1], src[2], src[3]])
}

fn is_skippable_magic(magic: u32) -> bool {
    magic & MAGIC_SKIPPABLE_MASK == MAGIC_SKIPPABLE_START
}

/// ZSTD_frameHeaderSize_internal. `src` has at least MIN_INPUT_SIZE bytes.
fn frame_header_size(src: &[u8]) -> usize {
    let fhd = src[MIN_INPUT_SIZE - 1];
    let dict_id = usize::from(fhd & 3);
    let single_segment = (fhd >> 5) & 1;
    let fcs_id = usize::from(fhd >> 6);
    let mut header_size = MIN_INPUT_SIZE
        + usize::from(1 - single_segment)
        + DID_FIELD_SIZE[dict_id]
        + FCS_FIELD_SIZE[fcs_id];
    if single_segment != 0 && fcs_id == 0 {
        header_size += 1;
    }
    header_size
}

/// ZSTD_getFrameHeader_advanced. Returns 0, or the input size it needs.
fn get_frame_header(h: &mut FrameHeader, src: &[u8]) -> Result<usize, ZstdError> {
    if src.len() < MIN_INPUT_SIZE {
        let to_copy = src.len().min(4);
        let mut hbuf = MAGIC_NUMBER.to_le_bytes();
        hbuf[..to_copy].copy_from_slice(&src[..to_copy]);
        if u32::from_le_bytes(hbuf) != MAGIC_NUMBER {
            hbuf = MAGIC_SKIPPABLE_START.to_le_bytes();
            hbuf[..to_copy].copy_from_slice(&src[..to_copy]);
            if !is_skippable_magic(u32::from_le_bytes(hbuf)) {
                return Err(ZstdError::Other);
            }
        }
        return Ok(MIN_INPUT_SIZE);
    }
    *h = FrameHeader::default();
    let magic = read_le32(src);
    if magic != MAGIC_NUMBER {
        if is_skippable_magic(magic) {
            if src.len() < SKIPPABLE_HEADER_SIZE {
                return Ok(SKIPPABLE_HEADER_SIZE);
            }
            h.skippable = true;
            h.dict_id = magic - MAGIC_SKIPPABLE_START;
            h.header_size = SKIPPABLE_HEADER_SIZE;
            h.frame_content_size = Some(u64::from(read_le32(&src[FRAME_ID_SIZE..])));
            return Ok(0);
        }
        return Err(ZstdError::Other);
    }
    let size = frame_header_size(src);
    if src.len() < size {
        return Ok(size);
    }
    let fhd_byte = src[MIN_INPUT_SIZE - 1];
    let mut pos = MIN_INPUT_SIZE;
    let dict_id_size = DID_FIELD_SIZE[usize::from(fhd_byte & 3)];
    let single_segment = fhd_byte & 32 != 0;
    let fcs_id = usize::from(fhd_byte >> 6);
    let mut window_size = 0;
    if fhd_byte & 8 != 0 {
        return Err(ZstdError::Other);
    }
    if !single_segment {
        let wl_byte = src[pos];
        pos += 1;
        let window_log = (wl_byte >> 3) + WINDOW_LOG_ABSOLUTE_MIN;
        if window_log > WINDOW_LOG_MAX {
            return Err(ZstdError::WindowTooLarge);
        }
        window_size = 1u64 << window_log;
        window_size += (window_size >> 3) * u64::from(wl_byte & 7);
    }
    let mut field = |size: usize| {
        let mut le = [0; 8];
        le[..size].copy_from_slice(&src[pos..pos + size]);
        pos += size;
        u64::from_le_bytes(le)
    };
    let dict_id = field(dict_id_size) as u32;
    let frame_content_size = match fcs_id {
        0 => single_segment.then(|| field(1)),
        1 => Some(field(2) + 256),
        _ => Some(field(FCS_FIELD_SIZE[fcs_id])),
    };
    // ZSTD_CONTENTSIZE_UNKNOWN is a value that the 8-byte field can hold.
    let frame_content_size = frame_content_size.filter(|&size| size != u64::MAX);
    if single_segment {
        window_size = frame_content_size.unwrap_or(u64::MAX);
    }
    *h = FrameHeader {
        frame_content_size,
        window_size,
        block_size_max: window_size.min(BLOCK_SIZE_MAX as u64) as usize,
        skippable: false,
        header_size: size,
        dict_id,
        checksum_flag: fhd_byte & 4 != 0,
    };
    Ok(0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockType {
    Raw = 0,
    Rle = 1,
    Compressed = 2,
}

struct BlockProperties {
    /// The size of the block's content in the stream.
    c_block_size: usize,
    block_type: BlockType,
    last_block: bool,
    orig_size: usize,
}

/// ZSTD_getcBlockSize.
fn get_c_block_size(src: &[u8]) -> Result<BlockProperties, ZstdError> {
    if src.len() < BLOCK_HEADER_SIZE {
        return Err(ZstdError::Other);
    }
    let c_block_header = u32::from_le_bytes([src[0], src[1], src[2], 0]);
    let c_size = (c_block_header >> 3) as usize;
    let (block_type, c_block_size) = match (c_block_header >> 1) & 3 {
        0 => (BlockType::Raw, c_size),
        1 => (BlockType::Rle, 1),
        2 => (BlockType::Compressed, c_size),
        _ => return Err(ZstdError::Other),
    };
    Ok(BlockProperties {
        c_block_size,
        block_type,
        last_block: c_block_header & 1 != 0,
        orig_size: c_size,
    })
}

/// ZSTD_findFrameCompressedSize_advanced. None if `src` does not begin with a
/// complete frame.
fn find_frame_compressed_size(src: &[u8]) -> Option<usize> {
    if src.len() >= SKIPPABLE_HEADER_SIZE && is_skippable_magic(read_le32(src)) {
        let size = u64::from(read_le32(&src[FRAME_ID_SIZE..])) + SKIPPABLE_HEADER_SIZE as u64;
        return (size <= src.len() as u64).then_some(size as usize);
    }
    let mut zfh = FrameHeader::default();
    if get_frame_header(&mut zfh, src) != Ok(0) {
        return None;
    }
    let mut ip = zfh.header_size;
    loop {
        let bp = get_c_block_size(&src[ip..]).ok()?;
        ip += BLOCK_HEADER_SIZE + bp.c_block_size;
        if ip > src.len() {
            return None;
        }
        if bp.last_block {
            break;
        }
    }
    if zfh.checksum_flag {
        ip += CHECKSUM_SIZE;
    }
    (ip <= src.len()).then_some(ip)
}

/// ZSTD_decompressBlock_internal and the entropy state of a frame, on top of
/// ruzstd.
struct BlockDecoder {
    decoder: FrameDecoder,
    window_size: usize,
}

/// Collects everything from `skip` on and leaves it all in ruzstd's buffer.
struct PeekWriter<'a> {
    skip: usize,
    out: &'a mut Vec<u8>,
}

impl Write for PeekWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.out
            .extend_from_slice(buf.get(self.skip..).unwrap_or_default());
        Ok(0)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl BlockDecoder {
    fn new() -> BlockDecoder {
        BlockDecoder {
            decoder: FrameDecoder::new(),
            window_size: 0,
        }
    }

    fn begin(&mut self, window_size: usize) -> Result<(), ZstdError> {
        // A frame header with a 128 KB window, which is what allows blocks of
        // any legal size, and no checksum. DStream checks everything the real
        // header says.
        const FRAME_HEADER: [u8; 6] = [0x28, 0xb5, 0x2f, 0xfd, 0, 7 << 3];
        self.window_size = window_size;
        self.decoder
            .init(&FRAME_HEADER[..])
            .map_err(|_| ZstdError::Other)?;
        // ruzstd gives access to its whole buffer only after a last block. It
        // takes more blocks after one, so an empty one comes first.
        self.feed(BlockType::Raw, true, 0, &[])
    }

    fn feed(
        &mut self,
        block_type: BlockType,
        last_block: bool,
        size: usize,
        content: &[u8],
    ) -> Result<(), ZstdError> {
        let header = u32::from(last_block) | (block_type as u32) << 1 | (size as u32) << 3;
        let header = header.to_le_bytes();
        self.decoder
            .decode_blocks(
                header[..BLOCK_HEADER_SIZE].chain(content),
                BlockDecodingStrategy::UptoBlocks(1),
            )
            .map(|_| ())
            .map_err(|_| ZstdError::Other)
    }

    /// Appends the decoded block to `out`.
    fn decode(
        &mut self,
        block_type: BlockType,
        size: usize,
        content: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<usize, ZstdError> {
        // As long as nothing is taken from ruzstd's ring buffer it does not
        // wrap around, and PeekWriter gets all of it in one piece. So let it
        // grow to twice the window, then empty it and put the window back.
        if self.decoder.can_collect() >= 2 * self.window_size.max(BLOCK_SIZE_MAX) {
            let history = self.decoder.collect().unwrap_or_default();
            for chunk in history[history.len() - self.window_size..].chunks(BLOCK_SIZE_MAX) {
                self.feed(BlockType::Raw, false, chunk.len(), chunk)?;
            }
        }
        let start = self.decoder.can_collect();
        self.feed(block_type, false, size, content)?;
        let decoded_size = self.decoder.can_collect() - start;
        if decoded_size != 0 {
            let before = out.len();
            self.decoder
                .collect_to_writer(PeekWriter { skip: start, out })
                .map_err(|_| ZstdError::Other)?;
            if out.len() - before != decoded_size {
                return Err(ZstdError::Other);
            }
        }
        Ok(decoded_size)
    }
}

/// XXH64 of the decoded frame. ruzstd does not export its hash, but it hashes
/// what is read from a decoder, so this passes the data through as raw blocks.
struct Checksum {
    decoder: BlockDecoder,
}

impl Checksum {
    fn new() -> Result<Checksum, ZstdError> {
        let mut decoder = BlockDecoder::new();
        decoder.begin(0)?;
        Ok(Checksum { decoder })
    }

    fn update(&mut self, data: &[u8]) -> Result<(), ZstdError> {
        for chunk in data.chunks(BLOCK_SIZE_MAX) {
            self.decoder
                .feed(BlockType::Raw, false, chunk.len(), chunk)?;
            self.decoder.decoder.collect();
        }
        Ok(())
    }

    fn verify(&self, expected: &[u8]) -> Result<(), ZstdError> {
        if self.decoder.decoder.get_calculated_checksum() != Some(read_le32(expected)) {
            return Err(ZstdError::Other);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamStage {
    Init,
    LoadHeader,
    Read,
    Load,
    Flush,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    GetFrameHeaderSize,
    DecodeBlockHeader,
    DecompressBlock,
    DecompressLastBlock,
    CheckChecksum,
    SkipFrame,
}

struct DStream {
    blocks: BlockDecoder,
    /// None if the frame has no checksum.
    checksum: Option<Checksum>,
    expected: usize,
    f_params: FrameHeader,
    decoded_size: u64,
    /// The most output a frame can have before the last block is checked.
    decoded_size_max: u64,
    b_type: BlockType,
    stage: Stage,
    rle_size: usize,

    stream_stage: StreamStage,
    in_buff: Vec<u8>,
    in_pos: usize,
    max_window_size: u64,
    /// The output of one block. Flushed up to `out_start`.
    out_buff: Vec<u8>,
    out_start: usize,
    header_buffer: [u8; FRAME_HEADER_SIZE_MAX],
    lh_size: usize,
    hostage_byte: bool,
    no_forward_progress: u32,
}

impl DStream {
    fn new(max_window_size: u64) -> DStream {
        DStream {
            blocks: BlockDecoder::new(),
            checksum: None,
            expected: 0,
            f_params: FrameHeader::default(),
            decoded_size: 0,
            decoded_size_max: 0,
            b_type: BlockType::Raw,
            stage: Stage::GetFrameHeaderSize,
            rle_size: 0,
            stream_stage: StreamStage::Init,
            in_buff: Vec::new(),
            in_pos: 0,
            max_window_size,
            out_buff: Vec::new(),
            out_start: 0,
            header_buffer: [0; FRAME_HEADER_SIZE_MAX],
            lh_size: 0,
            hostage_byte: false,
            no_forward_progress: 0,
        }
    }

    /// ZSTD_decompressStream. Returns the input used, the output written and
    /// whether that completes a frame (the C function's hint is 0).
    /// On an error, discard the decoder and any output from the failed call.
    fn decompress_stream(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> (usize, usize, Result<bool, ZstdError>) {
        let mut ip = 0;
        let mut op = 0;
        loop {
            match self.stream_stage {
                StreamStage::Init => {
                    self.stream_stage = StreamStage::LoadHeader;
                    self.lh_size = 0;
                    self.in_pos = 0;
                    self.out_start = 0;
                    self.out_buff.clear();
                    self.hostage_byte = false;
                }
                StreamStage::LoadHeader => {
                    let header = &self.header_buffer[..self.lh_size];
                    let h_size = match get_frame_header(&mut self.f_params, header) {
                        Ok(h_size) => h_size,
                        Err(err) => return (0, 0, Err(err)),
                    };
                    if h_size != 0 {
                        let to_load = h_size - self.lh_size;
                        let remaining_input = &input[ip..];
                        if to_load > remaining_input.len() {
                            self.header_buffer[self.lh_size..][..remaining_input.len()]
                                .copy_from_slice(remaining_input);
                            self.lh_size += remaining_input.len();
                            let header = &self.header_buffer[..self.lh_size];
                            if let Err(err) = get_frame_header(&mut self.f_params, header) {
                                return (input.len(), 0, Err(err));
                            }
                            return (input.len(), 0, Ok(false));
                        }
                        self.header_buffer[self.lh_size..h_size]
                            .copy_from_slice(&remaining_input[..to_load]);
                        self.lh_size = h_size;
                        ip += to_load;
                        continue;
                    }
                    if !self.f_params.skippable
                        && self
                            .f_params
                            .frame_content_size
                            .is_some_and(|size| (output.len() - op) as u64 >= size)
                    {
                        if let Some(c_size) = find_frame_compressed_size(input) {
                            match self.decompress_frame(&input[..c_size], &mut output[op..]) {
                                Ok(decompressed_size) => op += decompressed_size,
                                Err(err) => return (0, 0, Err(err)),
                            }
                            ip = c_size;
                            self.expected = 0;
                            self.stream_stage = StreamStage::Init;
                            break;
                        }
                    }
                    if let Err(err) = self.begin_frame() {
                        return (0, 0, Err(err));
                    }
                    self.stream_stage = StreamStage::Read;
                }
                StreamStage::Read => {
                    let needed_in_size = self.next_src_size_with_input_size(input.len() - ip);
                    if needed_in_size == 0 {
                        self.stream_stage = StreamStage::Init;
                        break;
                    }
                    if input.len() - ip >= needed_in_size {
                        let src = &input[ip..ip + needed_in_size];
                        if let Err(err) = self.decompress_continue_stream(src) {
                            return (0, 0, Err(err));
                        }
                        ip += needed_in_size;
                        continue;
                    }
                    if ip == input.len() {
                        break;
                    }
                    self.stream_stage = StreamStage::Load;
                }
                StreamStage::Load => {
                    let to_load = self.expected - self.in_pos;
                    let loaded_size = to_load.min(input.len() - ip);
                    // The content of a skippable frame is dropped.
                    if self.stage != Stage::SkipFrame {
                        self.in_buff.extend_from_slice(&input[ip..ip + loaded_size]);
                    }
                    ip += loaded_size;
                    self.in_pos += loaded_size;
                    if loaded_size < to_load {
                        break;
                    }
                    self.in_pos = 0;
                    let mut in_buff = mem::take(&mut self.in_buff);
                    if let Err(err) = self.decompress_continue_stream(&in_buff) {
                        return (0, 0, Err(err));
                    }
                    in_buff.clear();
                    self.in_buff = in_buff;
                }
                StreamStage::Flush => {
                    let to_flush = &self.out_buff[self.out_start..];
                    let flushed_size = to_flush.len().min(output.len() - op);
                    output[op..op + flushed_size].copy_from_slice(&to_flush[..flushed_size]);
                    op += flushed_size;
                    self.out_start += flushed_size;
                    if self.out_start != self.out_buff.len() {
                        break;
                    }
                    self.stream_stage = StreamStage::Read;
                }
            }
        }
        if ip == 0 && op == 0 {
            self.no_forward_progress += 1;
            if self.no_forward_progress >= NO_FORWARD_PROGRESS_MAX {
                // noForwardProgress_destFull or noForwardProgress_inputEmpty.
                if op == output.len() || ip == input.len() {
                    return (ip, op, Err(ZstdError::Other));
                }
            }
        } else {
            self.no_forward_progress = 0;
        }
        if self.expected == 0 {
            if self.out_start == self.out_buff.len() {
                if self.hostage_byte {
                    if ip >= input.len() {
                        self.stream_stage = StreamStage::Read;
                        return (ip, op, Ok(false));
                    }
                    ip += 1;
                }
                return (ip, op, Ok(true));
            }
            if !self.hostage_byte {
                ip -= 1;
                self.hostage_byte = true;
            }
        }
        (ip, op, Ok(false))
    }

    /// The end of ZSTD_decompressStream's zdss_loadHeader.
    fn begin_frame(&mut self) -> Result<(), ZstdError> {
        self.decoded_size = 0;
        if self.f_params.skippable {
            self.expected = read_le32(&self.header_buffer[FRAME_ID_SIZE..]) as usize;
            self.stage = Stage::SkipFrame;
            return Ok(());
        }
        self.decode_frame_header()?;
        self.expected = BLOCK_HEADER_SIZE;
        self.stage = Stage::DecodeBlockHeader;
        self.f_params.window_size = self.f_params.window_size.max(1 << WINDOW_LOG_ABSOLUTE_MIN);
        if self.f_params.window_size > self.max_window_size {
            return Err(ZstdError::WindowTooLarge);
        }
        // ZSTD_decodingBufferSize_internal. zstd's output buffer is a ring only
        // if the content is larger than that, otherwise it holds the content
        // and a block that goes beyond is an error.
        let block_size = self.f_params.block_size_max as u64;
        let ring_size = self.f_params.window_size + block_size * 2 + WILDCOPY_OVERLENGTH * 2;
        self.decoded_size_max = self
            .f_params
            .frame_content_size
            .filter(|&size| size <= ring_size)
            .unwrap_or(u64::MAX);
        self.blocks.begin(self.f_params.window_size as usize)
    }

    /// The checks of ZSTD_decodeFrameHeader, for `f_params`.
    fn decode_frame_header(&mut self) -> Result<(), ZstdError> {
        if self.f_params.dict_id != 0 {
            return Err(ZstdError::Other);
        }
        self.checksum = match self.f_params.checksum_flag {
            true => Some(Checksum::new()?),
            false => None,
        };
        Ok(())
    }

    /// ZSTD_decompress_usingDDict, for the one complete frame in `src`. There
    /// is no window limit here, because the output is the window.
    fn decompress_frame(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZstdError> {
        if is_skippable_magic(read_le32(src)) {
            return Ok(0);
        }
        get_frame_header(&mut self.f_params, src)?;
        self.decode_frame_header()?;
        self.blocks
            .begin(self.f_params.window_size.min(dst.len() as u64) as usize)?;
        let mut ip = self.f_params.header_size;
        let mut out = Vec::new();
        loop {
            let bp = get_c_block_size(&src[ip..])?;
            ip += BLOCK_HEADER_SIZE;
            let content = &src[ip..ip + bp.c_block_size];
            let decoded_size =
                self.blocks
                    .decode(bp.block_type, bp.orig_size, content, &mut out)?;
            if out.len() > dst.len()
                || bp.block_type == BlockType::Compressed
                    && bp.c_block_size.max(decoded_size) > self.f_params.block_size_max
            {
                return Err(ZstdError::Other);
            }
            ip += bp.c_block_size;
            if bp.last_block {
                break;
            }
        }
        if self
            .f_params
            .frame_content_size
            .is_some_and(|size| size != out.len() as u64)
        {
            return Err(ZstdError::Other);
        }
        if let Some(checksum) = &mut self.checksum {
            checksum.update(&out)?;
            checksum.verify(&src[ip..])?;
        }
        dst[..out.len()].copy_from_slice(&out);
        Ok(out.len())
    }

    /// ZSTD_nextSrcSizeToDecompressWithInputSize. Raw blocks pass through in
    /// pieces.
    fn next_src_size_with_input_size(&self, input_size: usize) -> usize {
        if self.stage != Stage::DecompressBlock && self.stage != Stage::DecompressLastBlock {
            return self.expected;
        }
        if self.b_type != BlockType::Raw {
            return self.expected;
        }
        input_size.min(self.expected).max(1)
    }

    fn decompress_continue_stream(&mut self, src: &[u8]) -> Result<(), ZstdError> {
        let is_skip_frame = self.stage == Stage::SkipFrame;
        self.out_buff.clear();
        self.out_start = 0;
        self.decompress_continue(src)?;
        if self.out_buff.is_empty() && !is_skip_frame {
            self.stream_stage = StreamStage::Read;
        } else {
            self.stream_stage = StreamStage::Flush;
        }
        Ok(())
    }

    /// ZSTD_decompressContinue. The output goes to `out_buff`.
    fn decompress_continue(&mut self, src: &[u8]) -> Result<(), ZstdError> {
        match self.stage {
            Stage::DecodeBlockHeader => {
                let bp = get_c_block_size(src)?;
                if bp.c_block_size > self.f_params.block_size_max {
                    return Err(ZstdError::Other);
                }
                self.expected = bp.c_block_size;
                self.b_type = bp.block_type;
                self.rle_size = bp.orig_size;
                if bp.c_block_size != 0 {
                    self.stage = match bp.last_block {
                        true => Stage::DecompressLastBlock,
                        false => Stage::DecompressBlock,
                    };
                    return Ok(());
                }
                self.next_block(bp.last_block);
                Ok(())
            }
            Stage::DecompressLastBlock | Stage::DecompressBlock => {
                let size = match self.b_type {
                    BlockType::Rle => self.rle_size,
                    _ => src.len(),
                };
                let r_size = self
                    .blocks
                    .decode(self.b_type, size, src, &mut self.out_buff)?;
                // Only raw blocks come in pieces.
                self.expected -= src.len();
                if r_size > self.f_params.block_size_max {
                    return Err(ZstdError::Other);
                }
                self.decoded_size += r_size as u64;
                if self.decoded_size > self.decoded_size_max {
                    return Err(ZstdError::Other);
                }
                if let Some(checksum) = &mut self.checksum {
                    checksum.update(&self.out_buff)?;
                }
                if self.expected > 0 {
                    return Ok(());
                }
                let last_block = self.stage == Stage::DecompressLastBlock;
                if last_block
                    && self
                        .f_params
                        .frame_content_size
                        .is_some_and(|s| s != self.decoded_size)
                {
                    return Err(ZstdError::Other);
                }
                self.next_block(last_block);
                Ok(())
            }
            Stage::CheckChecksum => {
                if let Some(checksum) = &self.checksum {
                    checksum.verify(src)?;
                }
                self.expected = 0;
                self.stage = Stage::GetFrameHeaderSize;
                Ok(())
            }
            Stage::SkipFrame => {
                self.expected = 0;
                self.stage = Stage::GetFrameHeaderSize;
                Ok(())
            }
            Stage::GetFrameHeaderSize => Err(ZstdError::Other),
        }
    }

    fn next_block(&mut self, last_block: bool) {
        if !last_block {
            self.expected = BLOCK_HEADER_SIZE;
            self.stage = Stage::DecodeBlockHeader;
        } else if self.checksum.is_some() {
            self.expected = CHECKSUM_SIZE;
            self.stage = Stage::CheckChecksum;
        } else {
            self.expected = 0;
            self.stage = Stage::GetFrameHeaderSize;
        }
    }
}
