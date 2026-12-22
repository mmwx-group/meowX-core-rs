use super::*;
// math/rand of the Go standard library, for the operation sequence of the Go test.
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use std::any::Any;
use std::rc::Rc;

#[test]
fn test_circular_deque_capacity() {
    let mut d: CircularDeque<i32> = CircularDeque::default();
    if !d.empty() || d.size() != 0 || d.capacity() != 0 {
        panic!("nonempty zero value");
    }
    // Fill, wrap around and expand with live entries on both sides of the split.
    for i in 0..3 {
        d.push_back(i);
    }
    d.pop_front();
    d.pop_front();
    for (i, want) in [3usize, 3, 4, 5, 6, 7, 8, 10].into_iter().enumerate() {
        d.push_back(i as i32 + 3);
        let got = d.capacity();
        if got != want {
            panic!("size {}: capacity {}, want {}", d.size(), got, want);
        }
    }
    for i in 0..d.size() {
        if *d.at(i) != i as i32 + 2 {
            panic!("unexpected value {} at {}", d.at(i), i);
        }
    }
    // Erase never shrinks, even when removing the front half of a deque.
    while d.size() > 5 {
        d.erase(0);
    }
    if d.capacity() != 10 || *d.front() != 6 {
        panic!("erase: capacity {}, front {}", d.capacity(), d.front());
    }
    for (i, want) in [5usize, 5, 3, 3, 3].into_iter().enumerate() {
        d.pop_front();
        if d.capacity() != want || d.size() != 4 - i {
            panic!(
                "pop {}: size {}, capacity {}, want {}",
                i,
                d.size(),
                d.capacity(),
                want
            );
        }
    }
    d.push_back(99);
    d.clear();
    if !d.empty() || d.buffer.capacity() != 0 || d.begin != 0 || d.end != 0 {
        panic!("clear retained storage");
    }
}

#[test]
fn test_circular_deque_retired_slots() {
    #[derive(Clone)]
    struct Entry {
        value: Rc<usize>,
        data: Rc<[u8]>,
        producer: Rc<dyn Any>,
    }
    let mut d: CircularDeque<Entry> = CircularDeque::default();
    let mut want: Vec<Entry> = Vec::new();
    let mut random = Rand::new(154);
    for step in 0..4096usize {
        let op = random.intn(10);
        if want.is_empty() || op < 5 {
            let id = Rc::new(step);
            let item = Entry {
                value: id.clone(),
                data: Rc::from([step as u8].as_slice()),
                producer: id,
            };
            d.push_back(item.clone());
            want.push(item);
        } else if op < 7 {
            d.pop_front();
            want.remove(0);
        } else {
            let i = random.intn(want.len());
            d.erase(i);
            want.remove(i);
        }
        if d.size() != want.len() || d.empty() != want.is_empty() {
            panic!("step {}: size {}, want {}", step, d.size(), want.len());
        }
        for (i, w) in want.iter().enumerate() {
            let got = d.at(i);
            if !Rc::ptr_eq(&got.value, &w.value)
                || !Rc::ptr_eq(&got.producer, &w.producer)
                || got.data.as_ptr() != w.data.as_ptr()
            {
                panic!("step {}: entry {} changed", step, i);
            }
        }
        for i in d.size()..d.buffer.len() {
            let slot = &d.buffer[(d.begin + i) % d.buffer.len()];
            if slot.is_some() {
                panic!("step {}: retired entry {} retained references", step, i);
            }
        }
    }
}

// push_front, pop_back and back are not in the Go baseline. They follow
// base/containers/circular_deque.h, as do the expected capacities.
#[test]
fn test_circular_deque_front_insertion_and_back_removal() {
    let mut d: CircularDeque<i32> = CircularDeque::new();
    for i in 0..6 {
        d.push_front(i);
        if *d.front() != i || *d.back() != 0 || d.size() != i as usize + 1 {
            panic!(
                "push_front {}: front {}, back {}, size {}",
                i,
                d.front(),
                d.back(),
                d.size()
            );
        }
    }
    // 3, then max(4, 3 + 3/4), max(5, 4 + 4/4), max(6, 5 + 5/4).
    if d.capacity() != 6 {
        panic!("capacity {}", d.capacity());
    }
    for i in 0..d.size() {
        if *d.at(i) != 5 - i as i32 {
            panic!("unexpected value {} at {}", d.at(i), i);
        }
    }
    d.push_back(-1);
    if *d.back() != -1 || d.capacity() != 7 {
        panic!("push_back: back {}, capacity {}", d.back(), d.capacity());
    }
    if d.pop_back() != -1 || d.pop_back() != 0 || d.pop_front() != 5 || *d.back() != 1 {
        panic!("pop order");
    }
    // Four entries are left in a capacity of 7: not enough waste to shrink.
    if d.size() != 4 || d.capacity() != 7 {
        panic!("size {}, capacity {}", d.size(), d.capacity());
    }
    // Three entries waste four slots: shrink to max(3, 3 + 3/4).
    if d.pop_back() != 1 || d.size() != 3 || d.capacity() != 3 {
        panic!("shrink: size {}, capacity {}", d.size(), d.capacity());
    }
    if *d.front() != 4 || *d.back() != 2 {
        panic!("front {}, back {}", d.front(), d.back());
    }
    for i in d.size()..d.buffer.len() {
        if d.buffer[(d.begin + i) % d.buffer.len()].is_some() {
            panic!("retired entry {} retained", i);
        }
    }
}
