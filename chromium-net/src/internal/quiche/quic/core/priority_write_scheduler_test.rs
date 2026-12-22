// Rust translation of internal/quiche/quic/core/priority_write_scheduler_test.go (naiveproxy-go e610e492).

use super::quic_session_test::bare_session;
use super::*;

const fn priority(urgency: i32, incremental: bool) -> HttpStreamPriority {
    HttpStreamPriority { urgency, incremental }
}

#[test]
fn test_priority_scheduler_registration_and_yield() {
    let mut w = WriteBlockedList::default();
    // The scheduler ignores callbacks that race ahead of registration or
    // arrive after destruction. Stream 0 is a valid HTTP request.
    w.add_stream(0);
    w.update_stream_priority(0, priority(0, true));
    assert!(!w.is_stream_blocked(0) && !w.should_yield(0) && w.num_blocked_streams() == 0, "unknown stream entered scheduler");
    for id in [0, 4, 8, 12, 16] {
        w.register_stream(id, false, priority(3, false));
        w.add_stream(id);
        w.add_stream(id);
    }
    // Changing just incremental preserves the position at urgency 3.
    w.update_stream_priority(0, priority(3, true));
    assert!(!w.should_yield(0) && w.should_yield(4) && w.num_blocked_streams() == 5, "equal urgency ordering");
    w.update_stream_priority(12, priority(1, true));
    w.update_stream_priority(4, priority(1, false));
    assert!(w.should_yield(0) && !w.should_yield(12) && w.should_yield(4), "reordered urgency queues");
    w.register_stream(2, true, priority(7, false));
    w.register_stream(6, true, priority(1, false));
    w.add_stream(6);
    w.add_stream(2);
    assert!(
        !w.should_yield(2) && w.should_yield(6) && w.should_yield(12) && w.num_blocked_special_streams() == 2,
        "static streams must preserve registration order"
    );
    w.unregister_stream(2);
    w.unregister_stream(8);
    w.add_stream(8);
    assert!(
        w.num_blocked_streams() == 5 && w.num_blocked_special_streams() == 1 && !w.is_stream_blocked(8),
        "retained unregistered stream"
    );
    for id in [6, 12, 4, 0, 16] {
        let got = w.pop_front();
        assert!(got == id && !w.is_stream_blocked(id), "pop {got} want {id}");
    }
}

#[test]
fn test_priority_scheduler_batch_threshold() {
    let mut w = WriteBlockedList::default();
    for id in [4, 8] {
        w.register_stream(id, false, priority(3, true));
        w.add_stream(id);
    }
    assert_eq!(w.pop_front(), 4, "first stream");
    w.update_bytes_for_stream(4, 15999);
    w.add_stream(4);
    assert_eq!(w.pop_front(), 4, "unfinished batch should remain at the front");
    w.update_bytes_for_stream(4, 1);
    w.add_stream(4);
    assert!(w.pop_front() == 8 && w.pop_front() == 4, "full batch should move to the back");
}

#[test]
fn test_stream_priority_change_order() {
    let s = bare_session(b"");
    let old_priority = HttpStreamPriority { urgency: DEFAULT_URGENCY, incremental: DEFAULT_INCREMENTAL };
    let st = Stream::new(0, &s, false);
    assert_eq!(st.priority.get(), old_priority);
    s.write_blocked_streams.borrow_mut().add_stream(st.id);
    let next = priority(1, true);
    let write_err = QuicError::new("control stream closed");
    let result = st.set_priority(
        next,
        Some(&|p| {
            let blocked = s.write_blocked_streams.borrow();
            let scheduled = blocked.priority_write_scheduler.stream_infos[&st.id].priority;
            assert!(
                p == next && st.priority.get() == next && scheduled == old_priority,
                "PRIORITY_UPDATE must follow the stream change and precede the scheduler change"
            );
            Err(write_err.clone())
        }),
    );
    assert_eq!(result, Err(write_err.clone()), "priority write error");
    let popped = s.write_blocked_streams.borrow_mut().priority_write_scheduler.pop_next_ready_stream_and_priority();
    assert_eq!(popped, (st.id, next), "scheduled stream");
}
