// Rust translation of internal/base/sequence_manager_impl_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;

pub(super) struct TestSequence {
    pub(super) now: Rc<Cell<TimeTicks>>,
    pub(super) executor: SingleThreadTaskExecutor,
    pub(super) r: Rc<SingleThreadTaskRunner>,
}

impl TestSequence {
    pub(super) fn c(&self) -> &ThreadControllerWithMessagePumpImpl {
        &self.executor.sequence_manager.controller
    }
    pub(super) fn advance(&self, d: TimeDelta) {
        self.now.set(self.now.get() + d);
    }
}

/// Drive the same controller one turn at a time, without a host wait.
pub(super) fn new_test_sequence() -> TestSequence {
    let now = Rc::new(Cell::new(TimeTicks::from_microseconds(1_000_000)));
    let executor = SingleThreadTaskExecutor::new();
    let clock = now.clone();
    *executor.sequence_manager.now_ticks.borrow_mut() = Rc::new(move || clock.get());
    let r = executor.task_runner();
    TestSequence { now, executor, r }
}

fn us(n: i64) -> TimeDelta {
    TimeDelta::from_microseconds(n)
}

fn append(order: &Rc<RefCell<String>>, s: &'static str) -> OnceClosure {
    let order = order.clone();
    Box::new(move || order.borrow_mut().push_str(s))
}

#[test]
fn test_sequence_manager_delayed_task_group() {
    let s = new_test_sequence();
    let order = Rc::new(RefCell::new(String::new()));
    s.r.post_delayed_task(append(&order, "d"), us(3));
    s.r.post_delayed_task(append(&order, "b"), us(2));
    s.r.post_delayed_task(append(&order, "c"), us(2));
    s.advance(us(1));
    let next = s.c().do_work();
    assert!(!next.immediate && next.delayed_run_time == s.now.get() + us(1) && order.borrow().is_empty(), "{next:?}");
    s.advance(us(2));
    // An immediate task posted before selection precedes the entire
    // overdue group. Its continuation is posted after promotion.
    let (r, o) = (s.r.clone(), order.clone());
    s.r.post_delayed_task(
        Box::new(move || {
            o.borrow_mut().push_str("a");
            r.post_task(append(&o, "e"));
        }),
        TimeDelta::ZERO,
    );
    while s.c().do_work().immediate {}
    assert_eq!(*order.borrow(), "abcde");
}

#[test]
fn test_task_queue_selector_immediate_starvation() {
    let s = new_test_sequence();
    let order = Rc::new(RefCell::new(String::new()));
    for ch in ["0", "1", "2", "3", "4", "5", "6", "7"] {
        let (r, o) = (s.r.clone(), order.clone());
        s.r.post_delayed_task(
            Box::new(move || {
                o.borrow_mut().push_str(ch);
                if ch == "0" {
                    r.post_task(append(&o, "a"));
                    r.post_task(append(&o, "b"));
                }
            }),
            TimeDelta::from_seconds(1),
        );
    }
    s.advance(TimeDelta::from_seconds(1));
    while s.c().do_work().immediate {}
    assert_eq!(*order.borrow(), "0123a456b7");
}

fn task_with_order(order: TaskOrder) -> Task {
    Task { callback: Box::new(|| {}), task_order: order, delayed_task_handle: DelayedTaskHandle::default() }
}

#[test]
fn test_task_order_sequence_number_rollover() {
    let before = TaskOrder { sequence_num: i32::MAX, ..TaskOrder::default() };
    let after = TaskOrder { sequence_num: i32::MIN, ..TaskOrder::default() };
    assert!(before.less(&after) && !after.less(&before), "TaskOrder must compare the signed difference");
    // DelayedIncomingQueue::Compare compares the two signed numbers directly.
    let (lhs, rhs) = (task_with_order(before), task_with_order(after));
    assert!(
        !DelayedIncomingQueue::less(&lhs, &rhs) && DelayedIncomingQueue::less(&rhs, &lhs),
        "unexpected delayed heap order"
    );
}

#[test]
fn test_cancel_delayed_task() {
    let s = new_test_sequence();
    let unexpected = || -> OnceClosure { Box::new(|| panic!("canceled task ran")) };
    let last = s.r.post_cancelable_delayed_task(unexpected(), TimeDelta::from_seconds(4));
    let first = s.r.post_cancelable_delayed_task(unexpected(), TimeDelta::from_seconds(1));
    let ready: Rc<RefCell<DelayedTaskHandle>> = Rc::new(RefCell::new(DelayedTaskHandle::default()));
    let ran = Rc::new(Cell::new(false));
    let (ready2, ran2) = (ready.clone(), ran.clone());
    *ready.borrow_mut() = s.r.post_cancelable_delayed_task(
        Box::new(move || {
            assert!(!ready2.borrow().is_valid(), "running task retained its handle");
            ran2.set(true);
        }),
        TimeDelta::from_seconds(2),
    );
    let other = s.r.post_cancelable_delayed_task(unexpected(), TimeDelta::from_seconds(2));
    last.cancel_task();
    first.cancel_task();
    first.cancel_task();
    let mut next = s.c().do_work();
    assert!(
        next.delayed_run_time == s.now.get() + TimeDelta::from_seconds(2) && !first.is_valid() && !last.is_valid(),
        "{next:?}"
    );
    s.now.set(next.delayed_run_time);
    assert!(s.c().do_work().immediate && ran.get() && other.is_valid(), "second task should still be queued");
    other.cancel_task();
    let ran3 = ran.clone();
    s.r.post_task(Box::new(move || ran3.set(false)));
    assert!(s.c().do_work().immediate && ran.get(), "a promoted task with an invalidated handle keeps its turn");
    next = s.c().do_work();
    assert!(!ran.get() && !next.immediate && next.delayed_run_time.is_null(), "{next:?}");
}
