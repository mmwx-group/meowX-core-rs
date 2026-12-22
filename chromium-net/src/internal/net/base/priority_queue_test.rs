// Rust translation of naiveproxy-go e610e492 internal/net/base/priority_queue_test.go.

use super::*;
use std::cell::Cell;
use std::rc::Rc;

#[test]
fn test_priority_queue_pointer_retains_insertion_priority() {
    struct Request {
        priority: Cell<u32>,
    }
    let request = |priority: u32| {
        Rc::new(Request {
            priority: Cell::new(priority),
        })
    };
    let mut q = PriorityQueue::<Rc<Request>>::new(5);
    let (low, high, last, first) = (request(0), request(4), request(4), request(4));
    q.insert(low.clone(), low.priority.get());
    let position = q.insert(high.clone(), high.priority.get());
    q.insert(last.clone(), last.priority.get());
    q.insert_at_front(first.clone(), first.priority.get());

    // The priority stored by Pointer is independent of the current value.
    high.priority.set(0);
    let mut it = q.first_max();
    for (i, want) in [&first, &high, &last, &low].into_iter().enumerate() {
        assert!(
            !it.is_null() && Rc::ptr_eq(q.value(it), want),
            "entry {i} is out of order"
        );
        it = q.get_next_towards_last_min(it);
    }
    assert!(it.is_null() && q.size() == 4, "expected four entries");
    assert!(
        Rc::ptr_eq(&q.erase(position), &high),
        "erased the wrong request"
    );
    for want in [&first, &last, &low] {
        let erased = q.erase(q.first_max());
        assert!(
            Rc::ptr_eq(&erased, want),
            "an erased entry remained in the queue"
        );
    }
    assert!(
        q.empty() && q.first_max().is_null(),
        "queue was not drained"
    );
}
