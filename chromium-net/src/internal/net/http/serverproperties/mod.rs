// 本目录对应 naiveproxy-go 的 internal/net/http/serverproperties（见 PORTING.md）。

#[cfg(feature = "p_net_serverprops")]
mod broken_alternative_services;
#[cfg(feature = "p_net_serverprops")]
#[allow(unused_imports)]
pub use broken_alternative_services::*;
#[cfg(feature = "p_net_serverprops")]
mod http_server_properties;
#[cfg(feature = "p_net_serverprops")]
#[allow(unused_imports)]
pub use http_server_properties::*;
#[cfg(all(test, feature = "p_net_serverprops"))]
mod http_server_properties_test;
