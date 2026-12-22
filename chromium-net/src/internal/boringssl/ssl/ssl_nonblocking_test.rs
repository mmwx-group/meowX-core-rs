// Rust translation of internal/boringssl/ssl/ssl_nonblocking_test.go (naiveproxy-go e610e492).
//
// Not translated: BenchmarkNonBlockingSSLWrite.

use std::cell::RefCell;
use std::rc::Rc;

use super::ssl_lib_test::read_full;
use super::tls_record_test::record_conn;
use super::*;

/// A bounded BIO accepts exactly its remaining credit and then asks SSL_write
/// to wait. No timer or operating-system socket is involved.
///
/// Go writes to any `io.Writer`; here the output always stays in `out`, which `read` consumes.
#[derive(Default)]
pub(super) struct BoundedBio {
    pub(super) credit: usize,
    pub(super) out: Vec<u8>,
    pub(super) err: Option<Error>,
}

impl Transport for BoundedBio {
    fn write(&mut self, p: &[u8]) -> Result<usize, Error> {
        if self.credit == 0 {
            return Err(self.err.clone().unwrap_or(ErrWantWrite.into()));
        }
        let n = p.len().min(self.credit);
        self.credit -= n;
        self.out.extend_from_slice(&p[..n]);
        Ok(n)
    }

    fn read(&mut self, p: &mut [u8]) -> Result<usize, Error> {
        if self.out.is_empty() {
            return Err(Error::Eof);
        }
        let n = p.len().min(self.out.len());
        p[..n].copy_from_slice(&self.out[..n]);
        self.out.drain(..n);
        Ok(n)
    }
}

#[test]
fn test_non_blocking_retry_timeout() {
    let mut c = record_conn(0x1301);
    let bio = Rc::new(RefCell::new(BoundedBio { credit: 17 * 1024, ..Default::default() }));
    c.set_bio(Box::new(bio.clone()));
    let input = vec![19; 2 * MAX_PLAIN_LENGTH + 1];
    let mut data = input.clone();
    assert_eq!(c.write(&data), (0, Err(ErrWantWrite.into())));
    assert_eq!((c.write_seq, c.unreported_bytes_written), (2, MAX_PLAIN_LENGTH));
    assert!(c.pending_write.is_borrowed());
    bio.borrow_mut().err = Some(Error::Timeout);
    assert_eq!(c.write(&data), (MAX_PLAIN_LENGTH, Err(Error::Timeout)));
    assert!(!c.pending_write.is_borrowed());
    data[MAX_PLAIN_LENGTH] ^= 0xff;
    bio.borrow_mut().err = None;
    bio.borrow_mut().credit = 4 * MAX_PLAIN_LENGTH;
    assert_eq!(c.write(&data[MAX_PLAIN_LENGTH..]).1, Err(ERR_BAD_WRITE_RETRY.into()));
    assert_eq!(c.write(&input[MAX_PLAIN_LENGTH..]), (MAX_PLAIN_LENGTH + 1, Ok(())));
    assert_eq!(c.write_seq, 3);
    assert_eq!(read_full(&mut c, &mut data), Ok(()));
    assert_eq!(data, input);
}

#[test]
fn test_non_blocking_write_ownership() {
    for abort in [false, true] {
        let mut c = record_conn(0x1301);
        let bio = Rc::new(RefCell::new(BoundedBio { credit: 17 * 1024, ..Default::default() }));
        c.set_bio(Box::new(bio.clone()));
        let data = vec![31; 4 * MAX_PLAIN_LENGTH + 3];
        assert_eq!(c.write(&data), (0, Err(ErrWantWrite.into())));
        assert!(
            c.write_buffer.is_allocated() && !c.write_buffer.is_empty(),
            "pending record lost its ciphertext"
        );
        assert_eq!(c.write(&data[..MAX_PLAIN_LENGTH - 1]), (0, Err(SSL_R_BAD_LENGTH.into())));
        assert_eq!(c.write(&data.clone()), (0, Err(ERR_BAD_WRITE_RETRY.into())));
        assert_eq!((c.write_seq, c.unreported_bytes_written), (2, MAX_PLAIN_LENGTH));
        if abort {
            assert_eq!(c.abort(), MAX_PLAIN_LENGTH);
            assert!(
                c.pending_write == PendingWrite::None
                    && c.write_buffer.is_empty()
                    && !c.write_buffer.is_allocated()
                    && c.unreported_bytes_written == 0,
                "aborted write retained input"
            );
            assert_eq!(c.write(&data).1, Err(Error::Closed));
            continue;
        }
        for i in 0.. {
            assert!(i <= 100, "stuck retry");
            bio.borrow_mut().credit = 1024;
            let result = c.write(&data);
            if result.1.is_ok() {
                assert_eq!((result.0, c.write_seq, c.unreported_bytes_written), (data.len(), 5, 0));
                assert!(!c.pending_write.is_borrowed());
                assert!(
                    !c.write_buffer.is_allocated() && c.write_buffer.is_empty(),
                    "flushed write retained storage"
                );
                break;
            }
            assert_eq!(result, (0, Err(ErrWantWrite.into())));
        }
        let mut got = vec![0; data.len()];
        assert_eq!(read_full(&mut c, &mut got), Ok(()));
        assert_eq!(got, data);
    }
}

#[test]
fn test_write_after_local_fatal_alert() {
    for credit in [0, 1, 24] {
        let mut c = record_conn(0x1301);
        c.set_bio(Box::new(BoundedBio { credit, ..Default::default() }));
        c.send_alert(ALERT_FATAL, SSL_AD_BAD_RECORD_MAC);
        let pending = c.write_buffer.data().to_vec();
        for i in 0..2 {
            let want = (0, Err(SSL_R_PROTOCOL_IS_SHUTDOWN.into()));
            assert_eq!(c.write(&[1]), want, "credit {credit}, write {i} after fatal alert");
        }
        assert_eq!(pending, c.write_buffer.data(), "write after shutdown discarded pending alert");
        c.abort();
        assert_eq!(c.write(&[1]).1, Err(Error::Closed));
    }
}
