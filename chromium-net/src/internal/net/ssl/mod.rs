// 本目录对应 naiveproxy-go 的 internal/net/ssl。连接任务经 `ConnectContext` / `ConnectSocket` 使用这里的 TLS。
// `HostTls`、`ClientContext`、`Conn` 是第一期由宿主做握手时的接口，现在只给测试当替身。

// p_quic_crypto 在 QUIC 那边合并进来之前没有定义（写在条目上的 allow 对被 cfg 掉的条目不起作用）。
#![allow(unexpected_cfgs)]

mod next_proto;
use next_proto::*;
mod ssl_cipher_suite_names;
pub use ssl_cipher_suite_names::*;
#[cfg(test)]
mod ssl_client_context;
#[cfg(test)]
pub use ssl_client_context::*;
mod ssl_client_socket;
pub use ssl_client_socket::*;
#[cfg(test)]
mod ssl_client_socket_impl_io;
#[cfg(test)]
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

// BoringSSL 握手接线层
mod cert_compression;
use cert_compression::*;
mod naive_proxy_bin;
pub use naive_proxy_bin::*;
mod native_client_context;
pub use native_client_context::*;
mod openssl_ssl_util;
use openssl_ssl_util::*;
mod socket_bio_adapter;
use socket_bio_adapter::*;
mod socket_bio_adapter_io;
use socket_bio_adapter_io::*;
mod ssl_client_session_cache;
use ssl_client_session_cache::*;
mod ssl_client_socket_impl;
pub use ssl_client_socket_impl::*;
mod ssl_client_socket_impl_native_io;
use ssl_client_socket_impl_native_io::*;
mod ssl_config_service;
pub use ssl_config_service::*;
mod ssl_connect_context;
pub use ssl_connect_context::*;
#[cfg(test)]
mod native_host_tls;

// QUIC 的胶水，依赖 internal/quiche/quic/core/crypto。p_quic_crypto 由 QUIC 那边定义，合并之前不编译。
#[cfg(all(feature = "p_quic_crypto"))]
mod proof_verifier_chromium;
#[cfg(all(feature = "p_quic_crypto"))]
use proof_verifier_chromium::*;
#[cfg(all(feature = "p_quic_crypto"))]
mod quic_chromium_client_session;
#[cfg(all(feature = "p_quic_crypto"))]
mod quic_session_pool;
#[cfg(all(feature = "p_quic_crypto"))]
pub use quic_session_pool::*;
#[cfg(all(feature = "p_quic_crypto"))]
mod tls_client_connection;
#[cfg(all(feature = "p_quic_crypto"))]
use tls_client_connection::*;
#[cfg(all(feature = "p_quic_crypto"))]
mod tls_client_handshaker;

#[cfg(test)]
mod cert_compression_test;
#[cfg(test)]
mod openssl_ssl_util_test;
#[cfg(test)]
mod reference_test;
#[cfg(test)]
mod ssl_client_socket_impl_native_test;
#[cfg(test)]
mod socket_bio_events_test;
#[cfg(test)]
mod client_hello_test;
#[cfg(test)]
mod ssl_client_session_cache_test;
#[cfg(test)]
mod socket_bio_adapter_test;
#[cfg(test)]
mod native_host_tls_test;
#[cfg(test)]
mod x509_cert_types_test;
#[cfg(test)]
mod socket_reference_test;
#[cfg(all(test, feature = "p_quic_crypto"))]
mod quic_proof_test;
#[cfg(all(test, feature = "p_quic_core"))]
mod quic_client_hello_test;
#[cfg(all(test, feature = "p_quic_crypto"))]
mod quic_crypto_config_test;
#[cfg(test)]
mod interop_test;
