// Rust translation of internal/base/time_ticks_windows_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_qpc_value_to_time_delta() {
    for (value, hz, want) in [
        (1i64, 10000000i64, 0i64),
        (10, 10000000, 1),
        (12345678, 10000000, 1234567),
        (0x8637BD05AF7 - 1, 10000000, (0x8637BD05AF7 - 1) / 10),
        (0x8637BD05AF7, 10000000, 0x8637BD05AF7 / 10),
        ((1 << 53) + 17, 10000000, ((1 << 53) + 17) / 10),
    ] {
        let got = qpc_value_to_time_delta(value, hz);
        assert_eq!(got, TimeDelta::from_microseconds(want), "QPC {value} at {hz} Hz");
    }
}
