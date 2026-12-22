// Rust translation of internal/quiche/quic/core/quic_ack_frame_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_packet_number_queue() {
    let mut q = PacketNumberQueue::default();
    q.add(NO_PACKET_NUMBER);
    q.add_range(4, NO_PACKET_NUMBER);
    q.add_range(NO_PACKET_NUMBER, 9);
    q.add_range(8, 8);
    q.add_range(9, 8);
    assert!(q.empty() && !q.remove_up_to(10) && !q.contains(NO_PACKET_NUMBER), "{q:?}");
    q.add(4);
    q.add_range(11, 14);
    q.add_range(9, 11);
    q.add_range(10, 13);
    q.add(14);
    q.add_range(1, 4);
    assert!(q.num_intervals() == 2 && q.min() == 1 && q.max() == 14 && q.last_interval_length() == 6, "{q:?}");
    let a = AckFrame { largest_acked: q.max(), packets: q.clone(), ..Default::default() };
    assert!(
        largest_acked(&a) == 14
            && !is_awaiting_packet(&a, 4, NO_PACKET_NUMBER)
            && is_awaiting_packet(&a, 8, 8)
            && !is_awaiting_packet(&a, 8, 9),
        "{a:?}"
    );
    assert!(!q.remove_up_to(NO_PACKET_NUMBER) && !q.remove_up_to(1) && q.remove_up_to(3) && q.min() == 3, "{q:?}");
    q.remove_smallest_interval();
    assert!(q.num_intervals() == 1 && q.min() == 9 && q.remove_up_to(15) && q.empty(), "{q:?}");
}
