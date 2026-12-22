// Rust translation of internal/quiche/common/quiche_circular_deque_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_circular_deque_capacity_and_wrap() {
    let mut d: QuicheCircularDeque<i32> = QuicheCircularDeque::new();
    if !d.empty() || d.size() != 0 || d.capacity() != 0 {
        panic!("nonempty initial deque");
    }
    for i in 1..=3 {
        d.push_back(i);
    }
    if d.capacity() != 3 || d.data.len() != 4 || *d.front() != 1 || *d.back() != 3 {
        panic!("initial growth");
    }
    d.pop_front();
    d.push_back(4);
    if d.end != 0 || *d.back() != 4 || d.data[0] != 0 {
        panic!("back and destruction at wrap");
    }
    d.pop_front();
    d.push_back(5);
    if *d.at(0) != 3 || *d.at(2) != 5 || d.size() != 3 {
        panic!("wrapped access");
    }
    d.push_back(6);
    if d.begin != 0 || d.end != 4 || d.capacity() != 6 {
        panic!("wrapped relocation");
    }
    for i in 0..4 {
        if *d.at(i) != i as i32 + 3 {
            panic!("relocated index {}", i);
        }
    }
    for i in 7..=19 {
        d.push_back(i);
    }
    if d.capacity() != 18 {
        panic!("growth before 1.25 factor {}", d.capacity());
    }
    d.push_back(20);
    d.push_back(21);
    if d.capacity() != 22 {
        panic!("1.25 growth {}", d.capacity());
    }
    while !d.empty() {
        d.pop_front();
    }
    let buf = d.data.as_ptr();
    for i in 0..1000 {
        d.push_back(i);
        d.pop_front();
    }
    if d.capacity() != 22 || d.data.as_ptr() != buf {
        panic!("capacity discarded on pop");
    }
}

#[test]
fn test_circular_deque_front_insertion_and_back_removal() {
    let mut d: QuicheCircularDeque<i32> = QuicheCircularDeque::new();
    d.push_front(3);
    d.push_front(2);
    d.push_back(4);
    d.push_front(1);
    if d.capacity() != 6 || d.size() != 4 || d.begin != 6 || *d.front() != 1 || *d.back() != 4 {
        panic!("front growth {:?}", d);
    }
    for i in (1..=4).rev() {
        if *d.back() != i {
            panic!("unexpected element {}", i);
        }
        d.pop_back();
        if d.data[d.end] != 0 {
            panic!("stale element");
        }
    }
    if !d.empty() || d.end != 6 {
        panic!("back wrap {:?}", d);
    }
}

#[test]
fn test_circular_deque_clear_retains_capacity() {
    // Go uses *int elements; an owning pointer that may be nil is Option<Box<i32>>.
    let mut d: QuicheCircularDeque<Option<Box<i32>>> = QuicheCircularDeque::new();
    d.clear();
    for i in 0..2 {
        d.push_back(Some(Box::new(i)));
    }
    d.pop_front();
    d.push_back(Some(Box::new(0)));
    d.push_back(Some(Box::new(0)));
    if d.begin <= d.end {
        panic!("expected wrapped queue");
    }
    let buf = d.data.as_ptr();
    d.clear();
    if !d.empty() || d.begin != 0 || d.end != 0 || d.data.as_ptr() != buf {
        panic!("clear should reset indices and retain capacity");
    }
    for p in &d.data {
        if p.is_some() {
            panic!("cleared queue retained a pointer");
        }
    }
    d.push_front(Some(Box::new(0)));
    d.push_back(Some(Box::new(0)));
    if d.size() != 2 || d.data.as_ptr() != buf {
        panic!("buffer was not reused");
    }
}

#[test]
fn test_circular_deque_reserve() {
    let mut d: QuicheCircularDeque<i32> = QuicheCircularDeque::new();
    d.reserve(3);
    d.push_back(1);
    d.push_back(2);
    d.push_back(3);
    d.pop_front();
    d.push_back(4);
    let first = d.front() as *const i32;
    d.reserve(2);
    d.reserve(3);
    if d.capacity() != 3 || d.front() as *const i32 != first {
        panic!("relocated despite sufficient capacity");
    }
    d.reserve(64);
    if d.capacity() != 64
        || d.data.len() != 65
        || d.size() != 3
        || *d.front() != 2
        || *d.at(1) != 3
        || *d.back() != 4
    {
        panic!("incorrect wrapped reservation");
    }
    while d.size() < d.capacity() {
        d.push_back(5);
    }
    d.push_back(6);
    if d.capacity() != 80 || *d.back() != 6 {
        panic!("reserved capacity grew incorrectly");
    }
}
