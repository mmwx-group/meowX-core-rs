// Rust translation of internal/base/timer_test.go (naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::Rc;

use super::sequence_manager_impl_test::new_test_sequence;
use super::*;

#[test]
fn test_one_shot_timer_restart() {
    let s = new_test_sequence();
    let timer = OneShotTimer::new();
    timer.start(&s.r, TimeDelta::from_seconds(1), Box::new(|| panic!("replaced task ran")));
    let called = Rc::new(Cell::new(false));
    let (t, r, c) = (timer.clone(), s.r.clone(), called.clone());
    timer.start(
        &s.r,
        TimeDelta::from_seconds(-1),
        Box::new(move || {
            assert!(!t.is_running(), "timer still running inside callback");
            let c = c.clone();
            t.start(&r, TimeDelta::from_seconds(2), Box::new(move || c.set(true)));
        }),
    );
    let next = s.c().do_work();
    assert!(
        timer.is_running() && next.delayed_run_time == s.now.get() + TimeDelta::from_seconds(2) && !called.get(),
        "{next:?}"
    );
    s.now.set(next.delayed_run_time);
    s.c().do_work();
    assert!(called.get() && !timer.is_running(), "one-shot timer did not fire and stop");
}

#[test]
fn test_repeating_timer_schedules_before_user_task() {
    let s = new_test_sequence();
    let timer = RepeatingTimer::new();
    let calls = Rc::new(Cell::new(0));
    let (t, c, now) = (timer.clone(), calls.clone(), s.now.clone());
    timer.start(
        &s.r,
        TimeDelta::from_seconds(1),
        Rc::new(move || {
            assert!(t.is_running(), "missing next task inside callback");
            c.set(c.get() + 1);
            now.set(now.get() + TimeDelta::from_milliseconds(1));
            if c.get() == 2 {
                t.stop();
            }
        }),
    );
    s.advance(TimeDelta::from_seconds(3));
    let expected = s.now.get() + TimeDelta::from_seconds(1);
    // The first run advances the clock by 1 ms after scheduling the next task.
    let next = s.c().do_work();
    assert!(next.delayed_run_time == expected, "{next:?} want {expected:?}");
    s.now.set(expected);
    let next = s.c().do_work();
    assert!(
        !next.immediate && next.delayed_run_time.is_null() && !timer.is_running() && calls.get() == 2,
        "{next:?} {}",
        calls.get()
    );
}
