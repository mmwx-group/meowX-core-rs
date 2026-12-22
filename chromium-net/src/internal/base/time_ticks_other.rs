// Rust binding for the platforms where the Go baseline has no native clock
// origin (internal/base/time_ticks_other.go in naiveproxy-go e610e492).

use super::*;

/// TimeTicks starts far from zero here, so the null value is older than any
/// idle timeout.
pub(super) fn time_ticks_origin_micros() -> i64 {
    1 << 52
}

/// null_time_ticks treats an unset sample as older than any idle timeout
/// where the host does not expose the native clock origin.
pub fn null_time_ticks() -> TimeTicks {
    TimeTicks::default()
}
