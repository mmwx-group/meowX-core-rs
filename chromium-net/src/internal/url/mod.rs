// 本目录对应 naiveproxy-go 的 internal/url（见 PORTING.md）。

#[cfg(feature = "p_url")]
mod gurl;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use gurl::*;
#[cfg(all(test, feature = "p_url"))]
mod gurl_test;
#[cfg(feature = "p_url")]
mod origin;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use origin::*;
#[cfg(feature = "p_url")]
mod scheme_host_port;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use scheme_host_port::*;
#[cfg(feature = "p_url")]
mod url_canon;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon::*;
#[cfg(feature = "p_url")]
mod url_canon_etc;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_etc::*;
#[cfg(feature = "p_url")]
mod url_canon_host;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_host::*;
#[cfg(feature = "p_url")]
mod url_canon_icu_alternatives_dummy;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_icu_alternatives_dummy::*;
#[cfg(feature = "p_url")]
mod url_canon_internal;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_internal::*;
#[cfg(feature = "p_url")]
mod url_canon_ip;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_ip::*;
#[cfg(feature = "p_url")]
mod url_canon_non_special_url;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_non_special_url::*;
#[cfg(feature = "p_url")]
mod url_canon_path;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_path::*;
#[cfg(feature = "p_url")]
mod url_canon_pathurl;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_pathurl::*;
#[cfg(feature = "p_url")]
mod url_canon_query;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_query::*;
#[cfg(feature = "p_url")]
mod url_canon_relative;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_relative::*;
#[cfg(feature = "p_url")]
mod url_canon_stdurl;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_canon_stdurl::*;
#[cfg(feature = "p_url")]
mod url_parse;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_parse::*;
#[cfg(feature = "p_url")]
mod url_parse_component;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_parse_component::*;
#[cfg(feature = "p_url")]
mod url_parse_internal;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_parse_internal::*;
#[cfg(feature = "p_url")]
mod url_util;
#[cfg(feature = "p_url")]
#[allow(unused_imports)]
pub use url_util::*;
