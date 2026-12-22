// Rust translation of internal/net/cert/caching_cert_verifier_test.go (naiveproxy-go e610e492).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::timeout;

use super::cert_verify_proc_test::*;
use super::*;
use crate::internal::base::{Time, TimeDelta};
use crate::internal::net::base;
use crate::internal::testutil::on_sequence;

#[tokio::test]
async fn test_verification_clock() {
    on_sequence(|runner| async move {
        let (roots, leaf) = test_certificate("proxy");
        let peer = create_from_der_cert_chain(&[leaf]).unwrap();
        let valid = unix_time(peer.parsed.valid_start + 1);
        let expired = unix_time(peer.parsed.valid_expiry + 1);

        for (name, worker, attempt, ocsp, samples, want) in [
            ("valid", valid, expired, &[][..], 4, base::OK),
            ("checked staple", valid, expired, &[1], 4, base::OK),
            ("expired", expired, valid, &[], 4, base::ERR_CERT_DATE_INVALID),
            ("fallback staple", expired, valid, &[1], 5, base::ERR_CERT_DATE_INVALID),
        ] {
            let v = Verifier::new(Some(&roots)).unwrap();
            // The cache lookup and miss have distinct timestamps. Only the
            // worker's first sample controls the validity of the chain.
            let lookup = valid + TimeDelta::from_seconds(-60);
            let start = valid + TimeDelta::from_microseconds(1234);
            let reads = Arc::new(AtomicUsize::new(0));
            let clock = |times: Vec<Time>| -> Clock {
                let reads = reads.clone();
                reads.store(0, Ordering::SeqCst);
                Arc::new(move || times[reads.fetch_add(1, Ordering::SeqCst).min(times.len() - 1)])
            };
            let params = RequestParams::new(Some(peer.clone()), "proxy.example", ocsp, &[]);
            let now = clock(vec![lookup, start, worker, attempt, valid]);
            let started = start_verification(&v, &runner, &params, now);
            assert_eq!(started.err, base::ERR_IO_PENDING, "{name}: unexpected cache hit");
            assert_eq!(started.done.await, Ok(want), "{name}");
            assert_eq!(reads.load(Ordering::SeqCst), samples, "{name}: clock reads");

            // Just before expiration the entry must still be valid, even
            // though the initial lookup was over a minute earlier.
            let now = clock(vec![start + VERIFICATION_TTL + TimeDelta::from_microseconds(-1)]);
            let started = start_verification(&v, &runner, &params, now);
            assert_eq!(started.err, want, "{name}: cached result");
            assert_eq!(reads.load(Ordering::SeqCst), 1, "{name}: clock reads of a cache hit");
        }
    })
    .await;
}

/// Joining a job gives each request a separate cache lifetime. It never
/// changes the clock or the validation already running on the worker.
#[tokio::test]
async fn test_joined_verification_clock() {
    on_sequence(|runner| async move {
        let (roots, leaf) = test_certificate("proxy");
        let v = Verifier::new(Some(&roots)).unwrap();
        let peer = create_from_der_cert_chain(&[leaf]).unwrap();
        let valid = unix_time(peer.parsed.valid_start + 1);
        let expired = unix_time(peer.parsed.valid_expiry + 1);
        let (started_tx, started) = oneshot::channel();
        let (resume, resume_rx) = mpsc::channel::<()>();
        let state = Mutex::new((0, Some(started_tx), resume_rx));
        let now: Clock = Arc::new(move || {
            let (calls, started, resume) = &mut *state.lock().unwrap();
            *calls += 1;
            if *calls == 3 {
                started.take().unwrap().send(()).unwrap();
                resume.recv().unwrap();
            }
            valid
        });
        let params = RequestParams::new(Some(peer.clone()), "proxy.example", &[], &[]);
        let (first, err) = v.verify(
            &runner,
            &params,
            &ResultSlot::default(),
            unreachable_callback("canceled request ran its callback"),
            Some(now),
        );
        assert_eq!(err, base::ERR_IO_PENDING);
        let sampled = timeout(Duration::from_secs(5), started).await;

        let second = start_verification(&v, &runner, &params, fixed_verification_time(expired));
        first.unwrap().cancel();
        resume.send(()).unwrap();
        sampled.expect("worker did not sample the verification time").unwrap();
        assert_eq!(second.err, base::ERR_IO_PENDING);
        let err = timeout(Duration::from_secs(5), second.done).await.expect("cancellation interrupted the other request");
        assert_eq!(err, Ok(base::OK));
        assert_eq!(v.cache.borrow().entries[&params.key].validity.verification_time, expired);
    })
    .await;
}
