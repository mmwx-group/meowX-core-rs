// Rust translation of internal/base/time_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_time_ticks_resolution() {
    for (ns, us) in [
        (-1001i64, -1i64),
        (-999, 0),
        (0, 0),
        (1, 0),
        (999, 0),
        (1000, 1),
        (1001, 1),
        (1999, 1),
        (2000, 2),
        (i64::MAX, 9223372036854775),
        (i64::MIN, -9223372036854775),
    ] {
        let got = nanoseconds(ns);
        assert_eq!(got, TimeDelta::from_microseconds(us), "nanoseconds({ns})");
    }
    assert_eq!(nanoseconds(1001) - nanoseconds(999), TimeDelta::from_microseconds(1), "lost tick across boundary");
    let mut last = time_ticks_now();
    for _ in 0..256 {
        let now = time_ticks_now();
        assert!(now >= last, "invalid monotonic tick {last:?} {now:?}");
        last = now;
    }
    assert!(!time_ticks_now().is_null());
    assert!(null_time_ticks().is_null());
    assert!(time_ticks_now() > null_time_ticks());
    let t0 = time_now();
    assert!(t0.unix() > 1_600_000_000, "wall clock {t0:?}");
}
