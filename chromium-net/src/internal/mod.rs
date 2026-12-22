// 目录结构与 naiveproxy-go 的 internal/ 一一对应（见 PORTING.md）。

#[cfg(any(feature = "p_base_util", feature = "p_base_task"))]
pub mod base;
#[cfg(any(feature = "p_bssl_internal", feature = "p_pki_der"))]
pub mod boringssl;
#[cfg(feature = "p_embedder")]
pub mod components;
#[cfg(feature = "p_base_util")]
pub mod modp_b64;
#[cfg(any(feature = "p_net_base", feature = "p_net_io"))]
pub mod net;
pub mod quiche;
#[cfg(test)]
pub mod testutil;
#[cfg(feature = "p_url")]
pub mod url;
