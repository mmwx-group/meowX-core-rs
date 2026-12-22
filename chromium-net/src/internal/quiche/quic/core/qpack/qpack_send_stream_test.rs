// Rust translation of internal/quiche/quic/core/qpack/qpack_send_stream_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;

type Events = Rc<RefCell<Vec<Vec<u8>>>>;

#[derive(Default)]
struct SendSequence {
    events: Events,
    failure: Cell<Option<&'static str>>,
}

struct Flush(Events);

impl Drop for Flush {
    fn drop(&mut self) {
        self.0.borrow_mut().push(b"flush".to_vec());
    }
}

impl StreamWriter for SendSequence {
    type Error = &'static str;
    type Flusher = Flush;
    fn scoped_packet_flusher(&self) -> Flush {
        self.events.borrow_mut().push(b"begin".to_vec());
        Flush(self.events.clone())
    }
    fn write_or_buffer_data(&self, data: &[u8], fin: bool) -> Result<(), &'static str> {
        assert!(!fin, "unexpected QPACK FIN");
        self.events.borrow_mut().push(data.to_vec());
        match self.failure.get() {
            Some(failure) => Err(failure),
            None => Ok(()),
        }
    }
    fn buffered_data_bytes(&self) -> u64 {
        27
    }
}

#[test]
fn test_send_stream_writes_type_once_before_payload() {
    for failure in [None, Some("cannot write stream type")] {
        let s = Rc::new(SendSequence::default());
        s.failure.set(failure);
        let stream = SendStream::new(s.clone(), 2);
        stream.write_stream_data(b"first");
        s.failure.set(None);
        stream.write_stream_data(b"second");
        let want: &[&[u8]] = if failure.is_some() {
            &[b"begin", b"\x02", b"flush", b"begin", b"flush"]
        } else {
            &[b"begin", b"\x02", b"first", b"flush", b"begin", b"second", b"flush"]
        };
        assert_eq!(*stream.err.borrow(), failure);
        assert_eq!(stream.num_bytes_buffered(), 27);
        assert_eq!(*s.events.borrow(), want);
    }
}
