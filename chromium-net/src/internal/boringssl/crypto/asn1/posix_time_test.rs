// Rust translation of internal/boringssl/crypto/asn1/posix_time_test.go (naiveproxy-go e610e492).

use super::*;

fn tm(year: i32, mon: i32, mday: i32, hour: i32, min: i32, sec: i32) -> TM {
    TM { year, mon, mday, hour, min, sec }
}

#[test]
fn test_limits() {
    for (want_sec, want_tm) in [
        (MIN_POSIX_TIME, tm(-1900, 0, 1, 0, 0, 0)),
        (-1, tm(69, 11, 31, 23, 59, 59)),
        (0, tm(70, 0, 1, 0, 0, 0)),
        (951782400, tm(100, 1, 29, 0, 0, 0)),
        (2147483647, tm(138, 0, 19, 3, 14, 7)),
        (MAX_POSIX_TIME, tm(8099, 11, 31, 23, 59, 59)),
    ] {
        let mut out = TM::default();
        let mut sec = 0i64;
        let mut n = 0i32;
        assert!(gm_time(want_sec, &mut out).is_some(), "failed {want_sec}");
        assert!(
            out == want_tm && time_gm(&out, &mut sec) && sec == want_sec,
            "failed {want_sec} {want_tm:?}, got {out:?} {sec}"
        );
        assert_eq!(
            time_gm32(&out, &mut n),
            want_sec <= i64::from(i32::MAX) && want_sec >= i64::from(i32::MIN),
            "32 bit time overflow"
        );
    }
    for v in [i64::MIN, MIN_POSIX_TIME - 1, MAX_POSIX_TIME + 1, i64::MAX] {
        let mut out = TM { year: 40, ..TM::default() };
        assert!(gm_time(v, &mut out).is_none(), "invalid time");
        assert_eq!(out.year, 40, "invalid time");
    }
}

#[test]
fn test_adjustment() {
    let a = tm(100, 1, 29, 23, 59, 59);
    let mut b = a;
    assert!(gm_time_adj(&mut b, 1, 1) && b == tm(100, 2, 2, 0, 0, 0), "{b:?}");
    let (mut d, mut s) = (0i32, 0i32);
    assert!(gm_time_diff(&mut d, &mut s, &b, &a) && d == -1 && s == -1, "{d} {s}");
    assert!(!gm_time_adj(&mut b, 0, i64::MAX) && !gm_time_adj(&mut b, i32::MAX, 0), "overflow");
    let mut min = tm(-1900, 0, 1, 0, 0, 0);
    assert!(!gm_time_adj(&mut min, 0, i64::MIN) && !gm_time_adj(&mut min, 0, -1), "underflow");
    for mut invalid in [
        tm(0, 1, 29, 0, 0, 0),
        tm(123, 3, 31, 0, 0, 0),
        tm(123, 0, 1, 23, 59, 60),
        tm(123, 12, 1, 0, 0, 0),
        tm(123, -1, 1, 0, 0, 0),
    ] {
        assert!(
            !gm_time_adj(&mut invalid, 0, 0) && !gm_time_diff(&mut d, &mut s, &a, &invalid),
            "{invalid:?}"
        );
    }
}

#[test]
fn test_gregorian_cycle() {
    let mut sec = MIN_POSIX_TIME;
    while sec < MIN_POSIX_TIME + 146097 * 86400 {
        let mut tm = TM::default();
        let mut back = 0i64;
        assert!(
            posix_to_tm(sec, &mut tm) && tm_to_posix(&tm, &mut back) && back == sec,
            "{sec} {tm:?} {back}"
        );
        sec += 86400;
    }
}
