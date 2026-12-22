// 本目录对应 naiveproxy-go 的 internal/net/ssl，但只有接口这一薄层（见 PORTING.md「第一期范围」）：
// Go 版在这里接着 BoringSSL 的握手状态机（`ssl_client_socket_impl.go`、`socket_bio_adapter*.go`、
// `ssl_client_session_cache.go`、`openssl_ssl_util.go`…），本移植不翻那一层，握手交给宿主（`HostTls`），
// 握手完成的 TLS 流再包成 `Conn` 交给上层。上层（连接任务、HTTP/2 会话）看到的接口与 Go 版相同。

mod next_proto;
use next_proto::*;
mod ssl_cipher_suite_names;
pub use ssl_cipher_suite_names::*;
mod ssl_client_context;
pub use ssl_client_context::*;
mod ssl_client_socket;
pub use ssl_client_socket::*;
mod ssl_client_socket_impl_io;
pub use ssl_client_socket_impl_io::*;
#[cfg(test)]
mod ssl_client_socket_impl_test;
mod ssl_config;
pub use ssl_config::*;
mod ssl_connection_status_flags;
pub use ssl_connection_status_flags::*;
#[cfg(test)]
mod ssl_connection_status_flags_test;
mod ssl_info;
pub use ssl_info::*;
