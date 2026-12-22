// 本目录对应 naiveproxy-go 的 internal/components/embedder_support（见 PORTING.md）。

#[cfg(all(feature = "p_embedder", any(target_os = "linux", target_os = "android")))]
mod uname_linux;
#[cfg(all(feature = "p_embedder", any(target_os = "linux", target_os = "android")))]
#[allow(unused_imports)]
pub use uname_linux::*;
#[cfg(all(feature = "p_embedder", not(any(target_os = "linux", target_os = "android"))))]
mod uname_other;
#[cfg(all(feature = "p_embedder", not(any(target_os = "linux", target_os = "android"))))]
#[allow(unused_imports)]
pub use uname_other::*;
#[cfg(feature = "p_embedder")]
mod user_agent_utils;
#[cfg(feature = "p_embedder")]
#[allow(unused_imports)]
pub use user_agent_utils::*;
#[cfg(all(test, feature = "p_embedder"))]
mod user_agent_utils_test;
