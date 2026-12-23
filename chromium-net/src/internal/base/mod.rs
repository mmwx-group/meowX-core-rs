// 本目录对应 naiveproxy-go 的 internal/base（见 PORTING.md）。

#[cfg(feature = "p_base_util")]
pub mod version_info;
#[cfg(feature = "p_base_util")]
mod base64;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use base64::*;
#[cfg(all(test, feature = "p_base_util"))]
mod base64_test;
#[cfg(feature = "p_base_util")]
mod circular_deque;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use circular_deque::*;
#[cfg(all(test, feature = "p_base_util"))]
mod circular_deque_test;
#[cfg(feature = "p_base_task")]
mod delayed_task_handle;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use delayed_task_handle::*;
#[cfg(feature = "p_base_util")]
mod escape;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use escape::*;
#[cfg(feature = "p_base_task")]
mod high_resolution_timer;
#[cfg(all(test, feature = "p_base_task"))]
mod high_resolution_timer_test;
#[cfg(feature = "p_base_util")]
mod icu_utf;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use icu_utf::*;
#[cfg(feature = "p_base_util")]
mod join_string_internal;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use join_string_internal::*;
#[cfg(feature = "p_base_util")]
mod lru_cache_internal;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use lru_cache_internal::*;
#[cfg(all(test, feature = "p_base_util"))]
mod lru_cache_internal_test;
#[cfg(feature = "p_base_task")]
mod message_pump_io;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use message_pump_io::*;
#[cfg(feature = "p_base_util")]
mod rand_util;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use rand_util::*;
#[cfg(feature = "p_base_util")]
mod rand_util_io;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use rand_util_io::*;
#[cfg(all(test, feature = "p_base_util"))]
mod rand_util_test;
#[cfg(feature = "p_base_task")]
mod sequence_manager_impl;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use sequence_manager_impl::*;
#[cfg(all(test, feature = "p_base_task"))]
mod sequence_manager_impl_test;
#[cfg(feature = "p_base_task")]
mod single_thread_task_executor;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use single_thread_task_executor::*;
#[cfg(feature = "p_base_task")]
mod single_thread_task_runner_io;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use single_thread_task_runner_io::*;
#[cfg(feature = "p_base_util")]
mod strcat;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use strcat::*;
#[cfg(all(test, feature = "p_base_util"))]
mod strcat_test;
#[cfg(feature = "p_base_util")]
mod string_number_conversions;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use string_number_conversions::*;
#[cfg(feature = "p_base_util")]
mod string_number_conversions_internal;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use string_number_conversions_internal::*;
#[cfg(all(test, feature = "p_base_util"))]
mod string_number_conversions_test;
#[cfg(feature = "p_base_util")]
mod string_split;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use string_split::*;
#[cfg(feature = "p_base_util")]
mod string_split_internal;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use string_split_internal::*;
#[cfg(all(test, feature = "p_base_util"))]
mod string_split_test;
#[cfg(feature = "p_base_util")]
mod string_tokenizer;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use string_tokenizer::*;
#[cfg(feature = "p_base_util")]
mod string_util;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use string_util::*;
#[cfg(feature = "p_base_task")]
mod task_order;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use task_order::*;
#[cfg(feature = "p_base_task")]
mod task_queue_impl;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use task_queue_impl::*;
#[cfg(feature = "p_base_task")]
mod task_queue_selector;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use task_queue_selector::*;
#[cfg(feature = "p_base_task")]
mod task_runner;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use task_runner::*;
#[cfg(all(test, feature = "p_base_task"))]
mod task_runner_test;
#[cfg(feature = "p_base_task")]
mod tasks;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use tasks::*;
#[cfg(feature = "p_base_task")]
mod thread_controller_with_message_pump_impl;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use thread_controller_with_message_pump_impl::*;
#[cfg(any(feature = "p_base_util", feature = "p_base_task"))]
mod time;
#[cfg(any(feature = "p_base_util", feature = "p_base_task"))]
#[allow(unused_imports)]
pub use time::*;
#[cfg(all(test, any(feature = "p_base_util", feature = "p_base_task")))]
mod time_test;
#[cfg(all(any(feature = "p_base_util", feature = "p_base_task"), any(target_os = "linux", target_os = "android")))]
mod time_ticks_linux;
#[cfg(all(any(feature = "p_base_util", feature = "p_base_task"), any(target_os = "linux", target_os = "android")))]
#[allow(unused_imports)]
pub use time_ticks_linux::*;
#[cfg(all(any(feature = "p_base_util", feature = "p_base_task"), not(any(target_os = "linux", target_os = "android", windows))))]
mod time_ticks_other;
#[cfg(all(any(feature = "p_base_util", feature = "p_base_task"), not(any(target_os = "linux", target_os = "android", windows))))]
#[allow(unused_imports)]
pub use time_ticks_other::*;
#[cfg(all(any(feature = "p_base_util", feature = "p_base_task"), windows))]
mod time_ticks_windows;
#[cfg(all(any(feature = "p_base_util", feature = "p_base_task"), windows))]
#[allow(unused_imports)]
pub use time_ticks_windows::*;
#[cfg(all(test, any(feature = "p_base_util", feature = "p_base_task"), windows))]
mod time_ticks_windows_test;
#[cfg(feature = "p_base_task")]
mod timer;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use timer::*;
#[cfg(all(test, feature = "p_base_task"))]
mod timer_test;
#[cfg(feature = "p_base_util")]
mod token;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use token::*;
#[cfg(feature = "p_base_util")]
mod trim_string_internal;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use trim_string_internal::*;
#[cfg(feature = "p_base_util")]
mod utf_string_conversion_utils;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use utf_string_conversion_utils::*;
#[cfg(feature = "p_base_util")]
mod utf_string_conversions;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use utf_string_conversions::*;
#[cfg(all(test, feature = "p_base_util"))]
mod utf_string_conversions_test;
#[cfg(feature = "p_base_util")]
mod version;
#[cfg(feature = "p_base_util")]
#[allow(unused_imports)]
pub use version::*;
#[cfg(all(test, feature = "p_base_util"))]
mod version_test;
#[cfg(feature = "p_base_task")]
mod work_deduplicator;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use work_deduplicator::*;
#[cfg(all(test, feature = "p_base_task"))]
mod work_deduplicator_test;
#[cfg(feature = "p_base_task")]
mod work_queue;
#[cfg(feature = "p_base_task")]
#[allow(unused_imports)]
pub use work_queue::*;
