// Rust 侧新增（Go 没有对应文件）：core::Stream 在 HTTP/3 这一层的几个接口。
// Go 靠结构化类型自动满足，这里逐个写出来。

use std::any::Any;

use super::super::{qpack, QuicError, SessionPacketFlusher, Stream, StreamReadState};
use super::*;

impl qpack::StreamWriter for Stream {
    type Error = QuicError;
    type Flusher = Box<dyn Any>;

    fn write_or_buffer_data(&self, data: &[u8], fin: bool) -> Result<(), QuicError> {
        Stream::write_or_buffer_data(self, data, fin)
    }
    fn buffered_data_bytes(&self) -> u64 {
        self.handle_buffered_data_bytes()
    }
    fn scoped_packet_flusher(&self) -> Box<dyn Any> {
        Box::new(Stream::scoped_packet_flusher(self))
    }
}

impl qpack::StreamSequencer for Stream {
    fn get_readable_region(&self) -> Vec<u8> {
        Stream::get_readable_region(self).to_vec()
    }
    fn mark_consumed(&self, bytes: u64) {
        Stream::mark_consumed(self, bytes);
    }
}

impl RequestSequencer for Stream {
    fn peek_region(&self, offset: u64, region: &mut Vec<u8>) -> Result<(), QuicError> {
        region.extend_from_slice(&Stream::peek_region(self, offset)?);
        Ok(())
    }
    fn copy_body(&self, offset: u64, dst: &mut [u8]) -> bool {
        self.copy_region(offset, dst)
    }
    fn mark_consumed(&self, n: u64) {
        Stream::mark_consumed(self, n);
    }
    fn read_state(&self) -> StreamReadState {
        Stream::read_state(self)
    }
    fn reset_with_error(&self, code: u64) {
        Stream::reset_with_error(self, code);
    }
}

impl HeadersWriter for Stream {
    type Flusher = SessionPacketFlusher;

    fn write_headers_frame(&self, header: &[u8], encoded_headers: &[u8], fin: bool) -> Result<(), QuicError> {
        Stream::write_headers_frame(self, header, encoded_headers, fin)
    }
    fn scoped_packet_flusher(&self) -> SessionPacketFlusher {
        Stream::scoped_packet_flusher(self)
    }
}

impl BodyWriter for Stream {
    fn write_or_buffer_body(&self, header: &[u8], body: &[u8], fin: bool) -> Result<usize, QuicError> {
        Stream::write_or_buffer_body(self, header, body, fin)
    }
}
