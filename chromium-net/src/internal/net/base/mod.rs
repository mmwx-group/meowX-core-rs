// 本目录对应 naiveproxy-go 的 internal/net/base（见 PORTING.md）。

#[cfg(feature = "p_net_base")]
mod auth;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use auth::*;
#[cfg(all(test, feature = "p_net_base"))]
mod auth_test;
#[cfg(feature = "p_net_base")]
mod ech_mode;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use ech_mode::*;
#[cfg(all(test, feature = "p_net_base"))]
mod gurl_test;
#[cfg(feature = "p_net_base")]
mod host_port_pair;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use host_port_pair::*;
#[cfg(feature = "p_net_io")]
mod io_buffer;
#[cfg(feature = "p_net_io")]
#[allow(unused_imports)]
pub use io_buffer::*;
#[cfg(all(test, feature = "p_net_io"))]
mod io_buffer_test;
#[cfg(feature = "p_net_base")]
mod ip_address;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use ip_address::*;
#[cfg(all(test, feature = "p_net_base"))]
mod ip_address_test;
#[cfg(feature = "p_net_base")]
mod load_states;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use load_states::*;
#[cfg(feature = "p_net_base")]
mod lookup_string_in_fixed_set;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use lookup_string_in_fixed_set::*;
#[cfg(feature = "p_net_base")]
mod net_error_list;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use net_error_list::*;
#[cfg(feature = "p_net_base")]
mod net_errors;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use net_errors::*;
#[cfg(all(feature = "p_net_base", any(unix, windows)))]
mod net_errors_errno;
#[cfg(all(feature = "p_net_base", any(unix, windows)))]
#[allow(unused_imports)]
pub use net_errors_errno::*;
#[cfg(all(test, feature = "p_net_base", unix))]
mod net_errors_errno_test;
#[cfg(all(feature = "p_net_base", any(unix, windows)))]
mod net_errors_native;
#[cfg(all(feature = "p_net_base", any(unix, windows)))]
#[allow(unused_imports)]
pub use net_errors_native::*;
#[cfg(all(feature = "p_net_base", not(any(unix, windows))))]
mod net_errors_other;
#[cfg(all(feature = "p_net_base", not(any(unix, windows))))]
#[allow(unused_imports)]
pub use net_errors_other::*;
#[cfg(all(feature = "p_net_base", unix))]
mod net_errors_posix;
#[cfg(all(feature = "p_net_base", unix))]
#[allow(unused_imports)]
pub use net_errors_posix::*;
#[cfg(feature = "p_net_base")]
mod net_errors_system;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use net_errors_system::*;
// The Windows table is plain numbers. Like the Go build (unix || windows),
// it is also compiled on Unix so that net_errors_errno_test covers it there.
#[cfg(all(feature = "p_net_base", any(unix, windows)))]
mod net_errors_win;
#[cfg(all(feature = "p_net_base", any(unix, windows)))]
#[allow(unused_imports)]
pub use net_errors_win::*;
#[cfg(feature = "p_net_base")]
mod net_string_util_icu_alternatives_dummy;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use net_string_util_icu_alternatives_dummy::*;
#[cfg(feature = "p_net_base")]
mod network_anonymization_key;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use network_anonymization_key::*;
#[cfg(feature = "p_net_base")]
mod priority_queue;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use priority_queue::*;
#[cfg(all(test, feature = "p_net_base"))]
mod priority_queue_test;
#[cfg(feature = "p_net_base")]
mod proxy_chain;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use proxy_chain::*;
#[cfg(all(test, feature = "p_net_base"))]
mod proxy_chain_test;
#[cfg(feature = "p_net_base")]
mod proxy_server;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use proxy_server::*;
#[cfg(feature = "p_net_base")]
mod proxy_string_util;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use proxy_string_util::*;
#[cfg(feature = "p_net_base")]
mod registry_controlled_domain;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use registry_controlled_domain::*;
#[cfg(all(test, feature = "p_net_base"))]
mod registry_controlled_domain_test;
#[cfg(feature = "p_net_io")]
mod stream_socket_io;
#[cfg(feature = "p_net_io")]
#[allow(unused_imports)]
pub use stream_socket_io::*;
#[cfg(all(test, feature = "p_net_io"))]
mod stream_socket_io_test;
#[cfg(feature = "p_net_base")]
mod url_util;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use url_util::*;
#[cfg(feature = "p_net_base")]
mod url_util_io;
#[cfg(feature = "p_net_base")]
#[allow(unused_imports)]
pub use url_util_io::*;
#[cfg(all(test, feature = "p_net_base"))]
mod url_util_test;
