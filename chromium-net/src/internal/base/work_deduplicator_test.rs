// Rust translation of internal/base/work_deduplicator_test.go (naiveproxy-go e610e492).

use super::sequence_manager_impl_test::new_test_sequence;
use super::*;

#[test]
fn test_work_deduplicator() {
    let d = WorkDeduplicator::default();
    assert!(
        !d.on_work_requested() && !d.on_delayed_work_requested() && d.bind_to_current_thread(),
        "a post before binding should wake the pump when bound"
    );
    assert!(!d.on_work_requested() && !d.on_delayed_work_requested(), "already scheduled");
    d.on_work_started();
    assert!(!d.on_work_requested(), "unexpected wake-up during the callback");
    d.will_check_for_more_work();
    assert!(
        !d.did_check_for_more_work(false) && d.on_delayed_work_requested(),
        "a post covered by the queue check kept the pump awake"
    );
    assert!(d.on_work_requested() && !d.on_work_requested(), "expected a single wake-up from idle");
    d.on_work_started();
    d.will_check_for_more_work();
    // The queue has been sampled, but the pump has not gone to sleep.
    assert!(
        !d.on_work_requested() && d.did_check_for_more_work(false),
        "lost a post between the queue check and the wait"
    );
    d.on_work_started();
    d.will_check_for_more_work();
    assert!(d.did_check_for_more_work(true) && !d.on_delayed_work_requested(), "missing immediate continuation");
}

#[test]
fn test_thread_controller_continuation() {
    let s = new_test_sequence();
    let r = s.r.clone();
    s.r.post_task(Box::new(move || {
        r.post_task(Box::new(|| {}));
        r.post_delayed_task(Box::new(|| {}), TimeDelta::from_hours(48));
    }));
    assert!(s.c().pump().take_wake(), "the first post should signal the host");
    assert!(
        s.c().do_work().immediate && !s.c().pump().take_wake(),
        "the immediate continuation should not signal the host"
    );
    let next = s.c().do_work();
    assert!(
        next.delayed_run_time == s.now.get() + TimeDelta::from_hours(24) && !s.c().pump().take_wake(),
        "the next pump wait should be capped at one day {next:?}"
    );
    s.advance(TimeDelta::from_hours(24));
    let next = s.c().do_work();
    assert!(
        next.delayed_run_time == s.now.get() + TimeDelta::from_hours(24),
        "capping a wait changed the task deadline {next:?}"
    );
}
