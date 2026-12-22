// Rust translation of internal/quiche/quic/core/quic_interval_set_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

#[test]
fn test_interval_empty_and_adjacent() {
    let mut span = Interval::new(10, 20);
    for empty in [Interval::new(0, 0), Interval::new(15, 15), Interval::new(21, 3)] {
        assert!(
            empty.empty()
                && empty.length() == 0
                && !span.contains_interval(empty)
                && !span.intersects(empty)
                && span.separated(empty),
            "empty interval {empty:?}"
        );
        assert!(!span.spanning_union(empty), "empty interval widened the union {empty:?}");
    }
    let adjacent = Interval::new(20, 23);
    assert!(
        !span.intersects(adjacent)
            && !span.separated(adjacent)
            && span.spanning_union(adjacent)
            && span == Interval::new(10, 23),
        "adjacent intervals {span:?}"
    );
    let mut s = IntervalSet::new();
    s.add(2, 4);
    s.add(8, 11);
    s.add(15, 17);
    s.add(4, 15);
    assert!(
        s.len() == 1
            && s[0] == Interval::new(2, 17)
            && s.is_disjoint(Interval::new(17, 20))
            && !s.contains_range(5, 5),
        "spanning union {s}"
    );
    s.difference(5, 11);
    assert!(
        s.len() == 2
            && s.trim_less_than(15)
            && s.len() == 1
            && s[0] == Interval::new(15, 17)
            && !s.trim_less_than(15),
        "trim {s}"
    );
}

#[test]
fn test_interval_intersection() {
    let mut rng = Rand::new(111);
    for i in 0..1024 {
        let mut lists = [IntervalSet::new(), IntervalSet::new()];
        let mut bits = [[false; 96]; 2];
        for k in 0..2 {
            let n = rng.intn(34);
            for _ in 0..n {
                let start = rng.intn(80);
                let stop = start + rng.intn(17);
                lists[k].add(start as u64, stop as u64);
                bits[k][start..stop].fill(true);
            }
        }
        let mut got = lists[0].clone();
        got.intersection(&lists[1]);
        for x in 0..96 {
            assert_eq!(got.contains(x as u64), bits[0][x] && bits[1][x], "{i} {x} {lists:?} {got}");
        }
        for (x, part) in got.iter().enumerate() {
            assert!(!part.empty() && (x == 0 || part.lo > got[x - 1].hi), "intersection not normalized {got}");
        }
    }
}

#[test]
fn test_invalid_packet_number_space() {
    assert!(
        get_packet_number_space(EncryptionLevel::LevelCount) == PacketNumberSpace::SpaceCount
            && get_encryption_level_to_send_ack_of_space(PacketNumberSpace::SpaceCount) == EncryptionLevel::LevelCount
            && EncryptionLevel::LevelCount.to_string() == "Unknown(4)",
        "invalid encryption level or number space was accepted"
    );
    assert_eq!(quic_error_code_to_string(QuicErrorCode(0xffffffff)), "INVALID_ERROR_CODE");
}
