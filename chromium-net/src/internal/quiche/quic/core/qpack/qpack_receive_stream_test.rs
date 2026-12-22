// Rust translation of internal/quiche/quic/core/qpack/qpack_receive_stream_test.go (naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

#[derive(Default)]
struct ReceiveSequence {
    regions: RefCell<Vec<Vec<u8>>>,
    decoded: RefCell<Vec<Vec<u8>>>,
    consumed: RefCell<Vec<u64>>,
}

impl StreamSequencer for ReceiveSequence {
    fn get_readable_region(&self) -> Vec<u8> {
        self.regions.borrow().first().cloned().unwrap_or_default()
    }
    fn mark_consumed(&self, n: u64) {
        self.consumed.borrow_mut().push(n);
        self.regions.borrow_mut().remove(0);
    }
}

impl ReceiveSession for ReceiveSequence {
    fn is_connected(&self) -> bool {
        self.decoded.borrow().last().map_or(true, |last| last != b"stop")
    }
}

impl StreamReceiver for ReceiveSequence {
    fn decode(&self, data: &[u8]) {
        assert!(
            self.decoded.borrow().len() == self.consumed.borrow().len() && data == self.regions.borrow()[0],
            "consumption must follow decoding of each readable region"
        );
        self.decoded.borrow_mut().push(data.to_vec());
    }
}

#[test]
fn test_receive_stream_on_data_available() {
    let s = Rc::new(ReceiveSequence::default());
    s.regions.replace(vec![b"first".to_vec(), b"next".to_vec()]);
    let stream = ReceiveStream::new(s.clone(), s.clone(), s.clone());
    stream.on_data_available();
    s.regions.replace(vec![b"stop".to_vec(), b"unread".to_vec()]);
    stream.on_data_available();
    assert_eq!(*s.decoded.borrow(), [b"first".to_vec(), b"next".to_vec(), b"stop".to_vec()]);
    assert_eq!(*s.consumed.borrow(), [5, 4, 4]);
    assert_eq!(s.regions.borrow().len(), 1);
}
