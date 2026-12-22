// 本目录对应 naiveproxy-go 的 internal/net/http（见 PORTING.md）。

#[cfg(feature = "p_net_base")]
pub mod httputil;
#[cfg(feature = "p_net_serverprops")]
pub mod serverproperties;
#[cfg(feature = "p_net")]
mod client_socket_handle;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use client_socket_handle::*;
#[cfg(feature = "p_net")]
mod client_socket_pool_manager;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use client_socket_pool_manager::*;
#[cfg(all(test, feature = "p_net_http_core"))]
mod connect_fuzz_test;
#[cfg(feature = "p_net")]
mod connect_job_params_factory;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use connect_job_params_factory::*;
#[cfg(all(test, feature = "p_net"))]
mod connect_job_params_factory_test;
#[cfg(feature = "p_net")]
mod fastopen;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use fastopen::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_cache;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_cache::*;
#[cfg(all(test, feature = "p_net_http_core"))]
mod http_auth_cache_test;
#[cfg(feature = "p_net_http_core")]
mod http_auth_challenge_tokenizer;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_challenge_tokenizer::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_controller;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_controller::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_handler;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_handler::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_handler_basic;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_handler_basic::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_handler_digest;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_handler_digest::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_handler_factory;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_handler_factory::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_handler_ntlm;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_handler_ntlm::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_handler_ntlm_portable;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_handler_ntlm_portable::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_multi_round_parse;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_multi_round_parse::*;
#[cfg(feature = "p_net_http_core")]
mod http_auth_ntlm_mechanism;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_ntlm_mechanism::*;
#[cfg(all(test, feature = "p_net_http_core"))]
mod http_auth_reference_test;
#[cfg(feature = "p_net_http_core")]
mod http_auth_scheme;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_auth_scheme::*;
#[cfg(all(test, feature = "p_net_http_core"))]
mod http_auth_test;
#[cfg(feature = "p_net_http_core")]
mod http_connection_info;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_connection_info::*;
#[cfg(all(test, feature = "p_net_http_core"))]
mod http_headers_test;
#[cfg(feature = "p_net")]
mod http_network_session;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use http_network_session::*;
#[cfg(feature = "p_net")]
mod http_network_session_io;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use http_network_session_io::*;
#[cfg(feature = "p_net")]
mod http_proxy_client_socket;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use http_proxy_client_socket::*;
#[cfg(feature = "p_net")]
mod http_proxy_connect_job;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use http_proxy_connect_job::*;
#[cfg(feature = "p_net")]
mod http_proxy_connect_job_io;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use http_proxy_connect_job_io::*;
#[cfg(all(test, feature = "p_net"))]
mod http_proxy_connect_job_test;
#[cfg(feature = "p_net_http_core")]
mod http_request_headers;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_request_headers::*;
#[cfg(feature = "p_net_http_core")]
mod http_request_info;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_request_info::*;
#[cfg(feature = "p_net_http_core")]
mod http_response_headers;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_response_headers::*;
#[cfg(feature = "p_net_http_core")]
mod http_response_info;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_response_info::*;
#[cfg(feature = "p_net_http_core")]
mod http_stream_parser;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_stream_parser::*;
#[cfg(all(test, feature = "p_net_http_core"))]
mod http_stream_parser_test;
#[cfg(feature = "p_net_http_core")]
mod http_util;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_util::*;
#[cfg(all(test, feature = "p_net_http_core"))]
mod http_util_test;
#[cfg(feature = "p_net_http_core")]
mod http_version;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use http_version::*;
#[cfg(feature = "p_net")]
mod proxy_client_socket;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use proxy_client_socket::*;
#[cfg(all(test, feature = "p_net"))]
mod proxy_client_socket_test;
#[cfg(all(test, feature = "p_net"))]
mod proxy_fastopen_test;
#[cfg(all(test, feature = "p_net_http_core"))]
mod reference_test;
#[cfg(all(test, feature = "p_net"))]
mod session_pool_test;
#[cfg(feature = "p_net_http_core")]
mod spdy_http_utils;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use spdy_http_utils::*;
#[cfg(all(test, feature = "p_net_http_core"))]
mod spdy_http_utils_test;
#[cfg(feature = "p_net")]
mod spdy_proxy_client_socket;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use spdy_proxy_client_socket::*;
#[cfg(all(test, feature = "p_net_http_core"))]
mod stream_reference_test;
#[cfg(feature = "p_net_http_core")]
mod structured_headers;
#[cfg(feature = "p_net_http_core")]
#[allow(unused_imports)]
pub use structured_headers::*;
// QUIC / HTTP/3
#[cfg(feature = "p_net")]
mod quic_proxy_client_socket;
#[cfg(feature = "p_net")]
#[allow(unused_imports)]
pub use quic_proxy_client_socket::*;
#[cfg(all(test, feature = "p_net"))]
mod quic_proxy_client_socket_test;
