// 本目录对应 naiveproxy-go 的 internal/net/socket（见 PORTING.md）。

#[cfg(feature = "p_net_socket")]
mod client_socket_handle;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use client_socket_handle::*;
#[cfg(all(test, feature = "p_net_socket"))]
mod client_socket_handle_test;
#[cfg(feature = "p_net_socket")]
mod client_socket_pool;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use client_socket_pool::*;
#[cfg(feature = "p_net_socket")]
mod client_socket_pool_manager;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use client_socket_pool_manager::*;
#[cfg(feature = "p_net_socket")]
mod client_socket_pool_manager_impl;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use client_socket_pool_manager_impl::*;
#[cfg(all(test, feature = "p_net_socket"))]
mod client_socket_pool_manager_impl_test;
#[cfg(feature = "p_net_socket")]
mod connect_job;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use connect_job::*;
#[cfg(feature = "p_net_socket")]
mod connect_job_io;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use connect_job_io::*;
#[cfg(all(test, feature = "p_net_socket"))]
mod connect_job_test;
#[cfg(feature = "p_net_socket")]
mod socket_pool_additional_capacity;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use socket_pool_additional_capacity::*;
#[cfg(feature = "p_net_socket")]
mod ssl_connect_job;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use ssl_connect_job::*;
#[cfg(all(test, feature = "p_net_socket"))]
mod ssl_connect_job_retry_test;
#[cfg(all(test, feature = "p_net_socket"))]
mod ssl_connect_job_test;
#[cfg(feature = "p_net_socket")]
mod tcp_connect_job;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use tcp_connect_job::*;
#[cfg(feature = "p_net_socket")]
mod tcp_connect_job_connector;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use tcp_connect_job_connector::*;
#[cfg(feature = "p_net_socket")]
mod transport_client_socket_pool;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use transport_client_socket_pool::*;
#[cfg(feature = "p_net_socket")]
mod transport_client_socket_pool_group;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use transport_client_socket_pool_group::*;
#[cfg(feature = "p_net_socket")]
mod transport_client_socket_pool_idle;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use transport_client_socket_pool_idle::*;
#[cfg(feature = "p_net_socket")]
mod transport_client_socket_pool_io;
#[cfg(feature = "p_net_socket")]
#[allow(unused_imports)]
pub use transport_client_socket_pool_io::*;
#[cfg(all(test, feature = "p_net_socket"))]
mod transport_client_socket_pool_test;
