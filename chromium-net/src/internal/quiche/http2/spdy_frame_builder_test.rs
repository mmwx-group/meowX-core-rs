// Rust translation of internal/quiche/http2/spdy_frame_builder_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::http2::decoder::{FrameType, FLAG_END_HEADERS, FRAME_HEADER_SIZE};

#[test]
fn test_builder_retains_frame_offsets_and_capacity() {
    let mut builder = FrameBuilder::new(2 * FRAME_HEADER_SIZE + 3);
    assert!(
        builder.begin_new_frame_with_length(FrameType::HEADERS, 0, 3, 1)
            && builder.write_uint8(0x82),
        "failed to start HEADERS"
    );
    assert!(
        builder.begin_new_frame_with_length(FrameType::CONTINUATION, FLAG_END_HEADERS, 3, 2),
        "failed to append CONTINUATION"
    );
    assert!(
        builder.offset == 10 && builder.length == 9 && builder.total_length() == 19,
        "frame offset {}, frame length {}, total {}",
        builder.offset,
        builder.length,
        builder.total_length()
    );
    assert!(
        !(builder.write_uint24(0x123456)
            || builder.seek(LENGTH_MASK + 1)
            || builder.total_length() != 19),
        "out-of-range write advanced buffer"
    );
    assert!(
        !(!builder.write_uint16(0x8486) || builder.write_uint8(0)),
        "unexpected capacity"
    );
    let got = builder.take();
    let want: &[u8] = &[
        0, 0, 1, 1, 0, 0, 0, 0, 3, 0x82, 0, 0, 2, 9, 4, 0, 0, 0, 3, 0x84, 0x86,
    ];
    assert!(
        got == want && builder.total_length() == 0 && builder.buffer.is_empty(),
        "take returned {:x?}, length after take {}",
        got,
        builder.total_length()
    );
}
