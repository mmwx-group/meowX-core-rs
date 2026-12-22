// 本目录对应 naiveproxy-go 的 internal/modp_b64（见 PORTING.md）。

#[cfg(feature = "p_base_util")]
mod modp_b64;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use modp_b64::*;
#[cfg(feature = "p_base_util")]
mod modp_b64_data;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use modp_b64_data::*;
