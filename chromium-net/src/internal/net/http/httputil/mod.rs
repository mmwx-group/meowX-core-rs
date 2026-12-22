// 本目录对应 naiveproxy-go 的 internal/net/http/httputil（见 PORTING.md）。

#[cfg(feature = "p_net_base")]
mod http_util;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use http_util::*;
