// 本目录对应 naiveproxy-go 的 internal/quiche/http2/decoder（见 PORTING.md）。

#[cfg(feature = "p_h2_decoder")]
mod altsvc_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use altsvc_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod continuation_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use continuation_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod data_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use data_payload_decoder::*;
mod decode_buffer;
#[allow(unused_imports)]
pub use decode_buffer::*;
#[cfg(all(test, feature = "p_h2_decoder"))]
mod decode_buffer_test;
#[cfg(feature = "p_h2_decoder")]
mod decode_http2_structures;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use decode_http2_structures::*;
mod decode_status;
#[allow(unused_imports)]
pub use decode_status::*;
#[cfg(feature = "p_h2_decoder")]
mod frame_decoder_state;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use frame_decoder_state::*;
// Rust 侧新增（Go 没有对应文件）：Go 标准库 math/rand 的移植，参考测试按固定种子生成操作序列时要用。
#[cfg(test)]
pub mod go_math_rand;
#[cfg(feature = "p_h2_decoder")]
mod goaway_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use goaway_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod headers_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use headers_payload_decoder::*;
mod http2_constants;
#[allow(unused_imports)]
pub use http2_constants::*;
#[cfg(all(test, feature = "p_h2_decoder"))]
mod http2_constants_test;
#[cfg(feature = "p_h2_decoder")]
mod http2_frame_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use http2_frame_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod http2_frame_decoder_listener;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use http2_frame_decoder_listener::*;
#[cfg(all(test, feature = "p_h2_decoder"))]
mod http2_frame_decoder_test;
#[cfg(feature = "p_h2_decoder")]
mod http2_structure_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use http2_structure_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod http2_structures;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use http2_structures::*;
#[cfg(feature = "p_h2_decoder")]
mod ping_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use ping_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod priority_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use priority_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod priority_update_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use priority_update_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod push_promise_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use push_promise_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod rst_stream_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use rst_stream_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod settings_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use settings_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod unknown_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use unknown_payload_decoder::*;
#[cfg(feature = "p_h2_decoder")]
mod window_update_payload_decoder;
#[cfg(feature = "p_h2_decoder")]
#[allow(unused_imports)]
pub use window_update_payload_decoder::*;
