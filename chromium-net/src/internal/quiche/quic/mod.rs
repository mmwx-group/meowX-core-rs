// 本目录对应 naiveproxy-go 的 internal/quiche/quic（见 PORTING.md；QUIC 专用的翻译约定见本目录 PORTING.md）。

#[cfg(any(feature = "p_quic_core", feature = "p_qpack", feature = "p_h3_codec", feature = "p_quic_crypto"))]
pub mod core;
