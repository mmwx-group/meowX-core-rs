// 本目录对应 naiveproxy-go 的 internal/base/version_info（见 PORTING.md）。

#[cfg(feature = "p_base_util")]
mod version_info;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use version_info::*;
#[cfg(feature = "p_base_util")]
mod version_info_values;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use version_info_values::*;
#[cfg(feature = "p_base_util")]
mod version_info_with_user_agent;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use version_info_with_user_agent::*;
