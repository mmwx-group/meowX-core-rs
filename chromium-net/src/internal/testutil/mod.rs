// 本目录对应 naiveproxy-go 的 internal/testutil（见 PORTING.md）。只在测试里编译。

pub mod headerblock;
#[cfg(feature = "p_base_task")]
mod request;
#[cfg(feature = "p_base_task")]
pub use request::*;
#[cfg(feature = "p_net_ssl")]
mod ssl_client_socket;
#[cfg(feature = "p_net_ssl")]
pub use ssl_client_socket::*;
