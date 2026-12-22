// Rust translation of internal/boringssl/ssl/ssl_buffer_test.go (naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::ssl_nonblocking_test::BoundedBio;
use super::tls_record_test::{record_conn, seal_for_test};
use super::*;

/// Make the TLS record available in stages, including only part of its
/// five-byte header. The transport must never see data of another record.
#[derive(Default)]
pub(super) struct FragmentedBio {
    pub(super) input: Vec<u8>,
    pub(super) read_err: Option<Error>,
}

impl Transport for FragmentedBio {
    fn read(&mut self, p: &mut [u8]) -> Result<usize, Error> {
        if p.len() > RECORD_HEADER_LENGTH {
            assert!(p.iter().all(|&v| v == 0), "new record exposed data from another record");
        }
        if self.input.is_empty() {
            return Err(self.read_err.clone().unwrap_or(ErrWantRead.into()));
        }
        let n = p.len().min(self.input.len());
        p[..n].copy_from_slice(&self.input[..n]);
        self.input.drain(..n);
        Ok(n)
    }

    fn write(&mut self, _: &[u8]) -> Result<usize, Error> {
        panic!("unexpected write");
    }
}

impl Connection {
    fn pending_app_data(&self) -> &[u8] {
        self.read_buffer.storage(self.pending_app_data.clone())
    }
}

#[test]
fn test_abort_both_record_directions() {
    for i in 0..40 {
        let mut c = record_conn(0x1301);
        let input = vec![i + 1; MAX_PLAIN_LENGTH];
        let wire = seal_for_test(&mut c, RECORD_APPLICATION_DATA, &input);
        c.set_bio(Box::new(FragmentedBio { input: wire, read_err: None }));
        assert_eq!(c.peek(), Ok(()));
        assert!(c.read_buffer.is_allocated() && c.pending_app_data() == input, "peek lost record");
        c.set_bio(Box::new(BoundedBio { credit: 5, ..Default::default() }));
        assert_eq!(c.write(&input), (0, Err(ErrWantWrite.into())));
        assert!(c.write_buffer.is_allocated());
        assert_eq!(c.pending_app_data(), input, "write reused live plaintext");
        assert_eq!(c.abort(), 0);
        assert!(
            !c.read_buffer.is_allocated()
                && !c.write_buffer.is_allocated()
                && c.pending_app_data.is_empty()
                && c.pending_write == PendingWrite::None
                && c.read_buffer.is_empty()
                && c.write_buffer.is_empty(),
            "aborted socket retained buffers"
        );
        assert_eq!(c.peek(), Err(Error::Closed));
    }
}

#[test]
fn test_read_record_storage() {
    for id in [0x1301, 0x1303, 0xc02f, 0xc013] {
        let mut c = record_conn(id);
        let raw = Rc::new(RefCell::new(FragmentedBio::default()));
        c.set_bio(Box::new(raw.clone()));
        for size in [MAX_PLAIN_LENGTH, 2, MAX_PLAIN_LENGTH] {
            let input = vec![0x75; size];
            let wire = seal_for_test(&mut c, RECORD_APPLICATION_DATA, &input);
            assert_eq!(c.peek(), Err(ErrWantRead.into()));
            assert!(c.read_buffer.is_empty() && !c.read_buffer.is_allocated(), "idle socket retained a record");
            assert!(!c.read_buffer.has_spare(), "idle socket retained the storage of a record");
            raw.borrow_mut().input = wire[..4].to_vec();
            assert_eq!(c.peek(), Err(ErrWantRead.into()));
            assert_eq!(c.read_buffer.len(), 4);
            assert!(!c.read_buffer.is_allocated(), "header did not use inline storage");
            raw.borrow_mut().input = wire[4..7].to_vec();
            assert_eq!(c.peek(), Err(ErrWantRead.into()));
            assert_eq!(c.read_buffer.data(), &wire[..7], "lost partial ciphertext");
            assert_eq!(c.read_buffer.cap(), wire.len());
            assert!(c.read_buffer.is_allocated());
            raw.borrow_mut().input = wire[7..].to_vec();
            assert_eq!(c.peek(), Ok(()));
            assert_eq!(c.pending_app_data(), input, "peek lost plaintext");
            let mut out = vec![0; size];
            assert_eq!(c.read(&mut out[..1]), Ok(1));
            assert!(c.read_buffer.is_allocated() && c.pending_app_data.len() == size - 1);
            assert_eq!(c.read(&mut out[1..]), Ok(size - 1));
            assert_eq!(out, input, "partial read lost plaintext");
            assert!(
                c.pending_app_data.is_empty() && !c.read_buffer.is_allocated() && c.read_buffer.is_empty(),
                "consumed record retained storage"
            );
            assert!(c.read_buffer.has_spare(), "the next record cannot reuse the storage");
        }
    }
}

#[test]
fn test_record_storage_on_error() {
    let mut c = record_conn(0x1301);
    let raw = BoundedBio { credit: 1, err: Some(Error::new("closed pipe")), ..Default::default() };
    let raw = Rc::new(RefCell::new(raw));
    c.set_bio(Box::new(raw.clone()));
    assert_eq!(c.write(&[0; MAX_PLAIN_LENGTH]), (0, Err(Error::new("closed pipe"))));
    assert!(
        c.write_buffer.is_empty() && !c.write_buffer.is_allocated(),
        "permanent write failure retained storage"
    );

    let mut c = record_conn(0x1301);
    c.set_bio(Box::new(raw.clone()));
    let mut wire = seal_for_test(&mut c, RECORD_APPLICATION_DATA, &[0; MAX_PLAIN_LENGTH]);
    wire.pop();
    raw.borrow_mut().out = wire;
    assert_eq!(c.peek(), Err(Error::UnexpectedEof));
    assert!(
        !c.read_buffer.is_allocated() && c.read_buffer.is_empty(),
        "truncated ciphertext retained storage"
    );
}

/// SocketBIOAdapter may report a write failure while its socket read is
/// pending. As in ssl_read_buffer_extend_to, a failed BIO_read keeps the
/// partial record. Completion of the earlier socket read can still win.
#[test]
fn test_bio_read_after_write_error() {
    let payload = b"0123456789";
    for cut in 0.. {
        let mut c = record_conn(0x1301);
        let wire = seal_for_test(&mut c, RECORD_APPLICATION_DATA, payload);
        if cut == wire.len() {
            break;
        }
        let closed = Error::new("closed pipe");
        let raw = FragmentedBio { input: wire[..cut].to_vec(), read_err: Some(closed.clone()) };
        let raw = Rc::new(RefCell::new(raw));
        c.set_bio(Box::new(raw.clone()));
        assert_eq!(c.peek(), Err(closed.clone()), "cut {cut}");
        let mut out = [0; 10];
        assert_eq!(c.read(&mut out), Err(closed.clone()), "cut {cut}");
        raw.borrow_mut().input = wire[cut..].to_vec();
        assert_eq!(c.read(&mut out), Ok(payload.len()), "cut {cut}");
        assert_eq!(&out, payload, "cut {cut}");
        assert_eq!(c.read(&mut out), Err(closed), "cut {cut}: missing write error after data");
        raw.borrow_mut().read_err = Some(Error::Eof);
        assert_eq!(c.read(&mut out), Err(Error::Eof), "cut {cut}: later read error");
    }
}
