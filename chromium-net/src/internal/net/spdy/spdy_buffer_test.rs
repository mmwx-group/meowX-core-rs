// Rust translation of internal/net/spdy/spdy_buffer_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::IOBuffer;

#[test]
fn test_read_queue_buffer_callbacks() {
    let queue = ReadQueue::new();
    #[derive(Debug, PartialEq)]
    struct Event {
        data: &'static str,
        size: usize,
        source: ConsumeSource,
    }
    let got: Rc<RefCell<Vec<Event>>> = Rc::default();
    let enqueue = |data: &'static str| {
        let buffer = Buffer::new(data.as_bytes());
        let got = got.clone();
        let weak: Weak<Buffer> = Rc::downgrade(&buffer);
        buffer.add_consume_callback(Rc::new(move |size, source| {
            got.borrow_mut().push(Event { data, size, source });
            if source == ConsumeSource::Consume {
                // The current pass must not visit a newly installed callback.
                let got = got.clone();
                let buffer = weak.upgrade().unwrap();
                buffer.add_consume_callback(Rc::new(move |size, source| {
                    got.borrow_mut().push(Event {
                        data: "extra",
                        size,
                        source,
                    });
                }));
            }
        }));
        queue.enqueue(buffer);
    };
    enqueue("ab");
    enqueue("c");
    enqueue("def");
    enqueue("gh");
    let out = IOBuffer::new(4);
    assert_eq!(queue.dequeue(&out), 4);
    assert_eq!(out.to_vec(), b"abcd");
    assert_eq!(queue.total_size(), 4);
    queue.clear();
    let event = |data, size, source| Event { data, size, source };
    let want = [
        event("def", 1, ConsumeSource::Consume),
        event("c", 1, ConsumeSource::Discard),
        event("ab", 2, ConsumeSource::Discard),
        event("def", 2, ConsumeSource::Discard),
        event("extra", 2, ConsumeSource::Discard),
        event("gh", 2, ConsumeSource::Discard),
    ];
    assert_eq!(*got.borrow(), want);
}

#[test]
fn test_read_buffer_callback_can_clear_queue() {
    let queue = Rc::new(ReadQueue::new());
    let first = Buffer::new(b"x");
    let second = Buffer::new(b"yz");
    queue.enqueue(first.clone());
    queue.enqueue(second.clone());
    let callbacks: Rc<RefCell<Vec<usize>>> = Rc::default();
    first.add_consume_callback({
        let callbacks = callbacks.clone();
        Rc::new(move |n, _| callbacks.borrow_mut().push(n))
    });
    second.add_consume_callback({
        let callbacks = callbacks.clone();
        let queue = Rc::downgrade(&queue);
        Rc::new(move |n, source| {
            callbacks.borrow_mut().push(n);
            if source == ConsumeSource::Consume {
                queue.upgrade().unwrap().clear();
            }
        })
    });
    assert_eq!(
        queue.dequeue(&IOBuffer::new(2)),
        2,
        "reentrant clear failed"
    );
    assert_eq!(queue.total_size(), 0, "reentrant clear failed");
    assert!(queue.is_empty(), "reentrant clear failed");
    assert_eq!(*callbacks.borrow(), [1, 1, 1]);
}

#[test]
fn test_read_queue_lifetimes() {
    let mut src = *b"abc";
    let b = Buffer::new(&src);
    src[1] = b'x';
    assert_eq!(&src, b"axc");
    b.consume(1);
    let write_view = b.get_io_buffer_for_remaining_data();
    let q = Rc::new(ReadQueue::new());
    let at_discard = Rc::new(Cell::new(0));
    b.add_consume_callback({
        let q = Rc::downgrade(&q);
        let at_discard = at_discard.clone();
        Rc::new(move |n, source| {
            assert_eq!((n, source), (2, ConsumeSource::Discard), "last callback");
            at_discard.set(q.upgrade().unwrap().total_size());
        })
    });
    q.enqueue(b);
    q.clear();
    assert_eq!(at_discard.get(), 2);
    assert_eq!(q.total_size(), 0);
    assert!(q.is_empty());
    assert_eq!(write_view.to_vec(), b"bc");
}

#[test]
fn test_read_queue_callbacks_may_refill_queue() {
    let q = Rc::new(ReadQueue::new());
    for &value in b"abcdef" {
        let b = Buffer::new(&[value]);
        let queue = Rc::downgrade(&q);
        b.add_consume_callback(Rc::new(move |n, source| {
            assert_eq!((n, source), (1, ConsumeSource::Discard), "discard");
            queue.upgrade().unwrap().enqueue(Buffer::new(&[value]));
        }));
        q.enqueue(b);
    }
    let last = Buffer::new(b"gh");
    let queue = Rc::downgrade(&q);
    last.add_consume_callback(Rc::new(move |_, source| {
        if source == ConsumeSource::Consume {
            let q = queue.upgrade().unwrap();
            assert_eq!(q.total_size(), 1, "remaining size during callback");
            q.enqueue(Buffer::new(b"!"));
        }
    }));
    q.enqueue(last);
    let out = IOBuffer::new(8);
    let n = q.dequeue(&out.slice(..7));
    assert_eq!(n, 7);
    assert_eq!(out.slice(..n).to_vec(), b"abcdefg", "first dequeue");
    let n = q.dequeue(&out);
    assert_eq!(n, 8);
    assert_eq!(out.slice(..n).to_vec(), b"h!fedcba", "second dequeue");
    assert!(q.is_empty());
}
