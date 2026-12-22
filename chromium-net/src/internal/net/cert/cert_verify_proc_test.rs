// Rust translation of internal/net/cert/cert_verify_proc_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;

use tokio::sync::oneshot;

use super::x509_cert_types_test::{principal_attribute, principal_name};
use super::*;
use crate::internal::base::{SingleThreadTaskRunner, Time};
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::{self, der, der::Input};
use crate::internal::net::base::{self, NetError};
use crate::internal::testutil::on_sequence;

/// 2026-12-19 00:00:00 UTC
pub(super) const DEC_19: i64 = 1797638400;

pub(super) fn unix_time(seconds: i64) -> Time {
    Time::from_unix_microseconds(seconds * 1_000_000)
}

pub(super) fn fixed_verification_time(at: Time) -> Clock {
    Arc::new(move || at)
}

/// The result of Verifier::verify and the two places it is delivered to.
pub(super) struct Started {
    pub(super) request: Option<Request>,
    pub(super) err: NetError,
    pub(super) result: ResultSlot,
    pub(super) done: oneshot::Receiver<NetError>,
}

/// Keeps immediate and pending results distinct.
pub(super) fn start_verification(v: &Rc<Verifier>, runner: &SingleThreadTaskRunner, params: &RequestParams, now: Clock) -> Started {
    let (tx, done) = oneshot::channel();
    let result = ResultSlot::default();
    let callback = Box::new(move |err| tx.send(err).unwrap());
    let (request, err) = v.verify(runner, params, &result, callback, Some(now));
    Started { request, err, result, done }
}

pub(super) async fn verify_cached_certificate(
    v: &Rc<Verifier>,
    runner: &SingleThreadTaskRunner,
    cert: Option<Arc<X509Certificate>>,
    hostname: &str,
    ocsp_response: &[u8],
    now: Time,
) -> (CertVerifyResult, NetError) {
    let params = RequestParams::new(cert, hostname, ocsp_response, &[]);
    let started = start_verification(v, runner, &params, fixed_verification_time(now));
    let mut err = started.err;
    if err == base::ERR_IO_PENDING {
        err = started.done.await.unwrap();
    }
    let result = started.result.borrow().clone();
    (result, err)
}

/// The synchronous verification that a worker runs, without network fetches.
pub(super) fn verify_directly(v: &Verifier, cert: Option<&Arc<X509Certificate>>, hostname: &str, when: Time) -> (CertVerifyResult, NetError) {
    let none = Input::default();
    let now = fixed_verification_time(when);
    v.verify_proc.verify(&StopFlag::default(), cert, hostname, &none, &none, PROC_VERIFY_DISABLE_NETWORK_FETCHES, &now)
}

/// Go's tests use a zero pathBuilderDelegateImpl with a trust store and flags.
pub(super) fn test_delegate<'a>(trust_store: &'a CertVerifyProcTrustStore<'a>, flags: u32) -> PathBuilderDelegateImpl<'a> {
    static NONE: Input = Input::from_static(&[]);
    PathBuilderDelegateImpl::new(
        Box::leak(Box::default()),
        "",
        &BUILTIN_CRL_SET,
        VerificationType::EV,
        flags,
        trust_store,
        &NONE,
        &NONE,
        get_ev_root_ca_metadata(),
        Default::default(),
        Time::default(),
        Box::leak(Box::new(Cell::new(false))),
    )
}

/// The PEM file and its DER certificate.
pub(super) fn test_certificate(name: &str) -> (Vec<u8>, Input) {
    let data = std::fs::read(format!("{}/src/internal/net/cert/testdata/{name}.pem", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let raw = pki::pem_decode_single(&data, "CERTIFICATE").expect(name);
    (data, Input::from(raw))
}

pub(super) fn compiled_roots() -> Vec<Input> {
    let (mut data, mut raw) = (bs::CBS::new(ROOT_STORE), bs::CBS::default());
    let mut roots = Vec::new();
    while data.len() != 0 {
        assert!(
            data.skip(1)
                && data.get_u8_length_prefixed(&mut raw)
                && data.get_u16_length_prefixed(&mut raw)
                && data.get_u16_length_prefixed(&mut raw),
            "truncated root store"
        );
        assert!(
            roots.len() < CHROME_ROOT_CERT_LIST.len() && CHROME_ROOT_CERT_LIST[roots.len()].root_cert_der[..] == *raw.data(),
            "generated DER slice differs from packed root store"
        );
        roots.push(Input::copy_from_slice(raw.data()));
    }
    assert_eq!(roots.len(), 115, "Chrome v39 has 115 anchors");
    roots
}

fn is_unchecked(result: &CertVerifyResult) -> bool {
    result.ocsp_result.response_status == pki::OCSPResponseStatus::NotChecked
        && result.ocsp_result.revocation_status == pki::OCSPRevocationStatus::Unknown
}

#[tokio::test]
async fn test_incomplete_verification_never_reports_good_ocsp() {
    on_sequence(|runner| async move {
        let (roots, leaf) = test_certificate("proxy");
        let v = Verifier::new(Some(&roots)).unwrap();
        let cert = create_from_der_cert_chain(&[leaf]);
        let now = unix_time(DEC_19);
        // A worker that was told to stop before it ran.
        let stop = StopFlag::default();
        stop.stop();
        let params = RequestParams::new(cert.clone(), "proxy.example", &[], &[]);
        let clock = fixed_verification_time(now);
        let (result, err) = do_verify_on_worker_thread(&stop, &v.verify_proc, &params, PROC_VERIFY_DISABLE_NETWORK_FETCHES, &clock);
        assert!(err == base::ERR_ABORTED && is_unchecked(&result));
        let (result, err) = verify_cached_certificate(&v, &runner, None, "proxy.example", &[], now).await;
        assert!(err == base::ERR_CERT_INVALID && is_unchecked(&result));
        let started = start_verification(&v, &runner, &params, clock);
        assert!(started.err == base::ERR_IO_PENDING && is_unchecked(&started.result.borrow()));
        assert_eq!(started.done.await, Ok(base::OK));
    })
    .await;
}

#[test]
fn test_verify_hostname() {
    let long_label = "a".repeat(64) + ".example.org";
    for (host, dns, want) in [
        ("example.org", "EXAMPLE.ORG.", true),
        ("Example.ORG.", "example.org", true),
        ("example.org", "*.org", false),
        ("proxy.example.org", "*.example.org", true),
        ("a.b.example.org", "*.example.org", false),
        ("a.example.org", "a*.example.org", false),
        ("a.co.uk", "*.co.uk", false),
        ("a.b.co.uk", "*.b.co.uk", true),
        ("a.blogspot.com", "*.blogspot.com", true),
        ("a.test", "*.test", false),
        ("a.b.test", "*.b.test", true),
        ("a.b.ck", "*.b.ck", false),
        ("a.www.ck", "*.www.ck", true),
        ("a.k.city.kawasaki.jp", "*.k.city.kawasaki.jp", true),
        ("example.org", "example.org\x00.invalid", false),
        ("localhost", "*", false),
        ("localhost", "localhost", true),
        ("127.0.0.1", "127.0.0.1", false),
        ("::1", "::1", false),
        ("127.0.0.1", "*.0.0.1", false),
        ("a.example.123", "*.example.123", false),
        ("a..example", "a..example", false),
        ("a.-test", "a.-test", false),
        (&long_label, "*.example.org", false),
    ] {
        assert_eq!(verify_hostname(host, &[dns], &[]), want, "{host:?} vs {dns:?}");
    }
    let ips = [Input::from_static(&[127, 0, 0, 1]), Input::from_static(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])];
    let no_names: [&str; 0] = [];
    for s in ["127.0.0.1", "0177.0.0.1", "127.1", "0x7f000001", "2130706433", "::1", "0:0::1"] {
        assert!(verify_hostname(s, &no_names, &ips), "rejected {s:?}");
    }
    for s in ["127.0.0.2", "[::1]", "::1%1", "::ffff:127.0.0.1", "127.0.0.1.example.org", "127.0.0.1.."] {
        assert!(!verify_hostname(s, &no_names, &ips), "accepted {s:?}");
    }
}

#[test]
fn test_compiled_store() {
    let v = Verifier::new(None).unwrap();
    assert!(
        get_trust_anchor_ids_from_compiled_in_root_store().len() == 28 && get_ev_root_ca_metadata().policy_oids.len() == 3,
        "wrong trust metadata"
    );
    let (custom_pem, custom_der) = test_certificate("proxy");
    let custom = Verifier::new(Some(&custom_pem)).unwrap();
    let custom_cert = parse_certificate_from_buffer(&custom_der, None).unwrap();
    let (store, custom_store) = (&v.verify_proc.store, &custom.verify_proc.store);
    assert!(
        !store.get_trust_store().get_trust(&custom_cert).is_trust_anchor()
            && custom_store.get_trust_store().get_trust(&custom_cert).is_trust_anchor(),
        "private CA escaped the client trust store"
    );
    for der in compiled_roots() {
        let c = parse_certificate_from_buffer(&der, None).unwrap();
        assert!(
            store.is_known_root(&c) && store.get_trust_store().get_trust(&c).is_trust_anchor(),
            "missing compiled trust anchor"
        );
        assert!(
            custom_store.get_trust_store().get_trust(&c).has_unspecified_trust(),
            "RootCAs extended the compiled trust store instead of replacing it"
        );
    }
    for hashes in [BLOCKED_SPKIS, KNOWN_INTERCEPTION] {
        for h in hashes.chunks(32) {
            assert!(in_hash_list(hashes, h.try_into().unwrap()), "missing SPKI {h:x?}");
        }
    }
    assert!(Verifier::new(Some(b"bad bundle")).is_err(), "accepted invalid trust bundle");
}

#[test]
fn test_public_root_verification_metadata() {
    let v = Verifier::new(None).unwrap();
    let trust = CertVerifyProcTrustStore::new(&v.verify_proc.store, &v.verify_proc.additional_trust_store);
    for info in &CHROME_ROOT_CERT_LIST {
        let cert = parse_certificate_from_buffer(&info.root_cert_der, None).unwrap();
        let target = create_from_buffer(info.root_cert_der.clone(), Vec::new()).unwrap();
        let mut path = pki::CertPathBuilderResultPath {
            certs: vec![cert],
            last_cert_trust: pki::for_trust_anchor(),
            ..Default::default()
        };
        let data = get_or_create_path_builder_delegate_data(&mut path);
        data.scts = vec![SignedCertificateTimestampAndStatus { status: SCT_STATUS_OK, ..Default::default() }];
        data.ct_policy_compliance = CTPolicyCompliance::BuildNotTimely;
        data.ct_requirement_status = CTRequirementsStatus::RequirementsMet;
        assert_eq!(get_or_create_path_builder_delegate_data(&mut path).scts.len(), 1, "path delegate state was recreated");
        let mut result = CertVerifyResult::new();
        let code = assign_verify_result(&target, Some(&path), VerificationType::DV, true, &trust, &mut result);
        assert!(
            code == base::OK
                && result.is_issued_by_known_root
                && result.crs_root_id == info.crs_root_id
                && result.scts.len() == 1
                && result.scts[0].status == SCT_STATUS_OK
                && result.policy_compliance == CTPolicyCompliance::BuildNotTimely
                && result.ct_requirement_status == CTRequirementsStatus::RequirementsMet
                && result.cert_status & CERT_STATUS_REV_CHECKING_ENABLED != 0,
            "metadata for root {}: code={code} result={result:?}",
            info.crs_root_id
        );
    }
}

#[test]
fn test_revocation_policy_and_default_ct() {
    let (roots, leaf) = test_certificate("proxy");
    let v = Verifier::new(Some(&roots)).unwrap();
    let private = vec![parse_certificate_from_buffer(&leaf, None).unwrap()];
    let public = vec![parse_certificate_from_buffer(&CHROME_ROOT_CERT_LIST[0].root_cert_der, None).unwrap()];
    let trust = CertVerifyProcTrustStore::new(&v.verify_proc.store, &v.verify_proc.additional_trust_store);
    let checking = PROC_VERIFY_REV_CHECKING_REQUIRED_LOCAL_ANCHORS | PROC_VERIFY_REV_CHECKING_ENABLED;
    let mut d = test_delegate(&trust, PROC_VERIFY_DISABLE_NETWORK_FETCHES | checking);
    assert_eq!(d.choose_revocation_policy(&private), no_revocation_checking(), "explicit network prohibition was overridden");
    d.flags = checking;
    let p = d.choose_revocation_policy(&private);
    assert!(
        p.check_revocation && p.crl_allowed && !p.enforce_baseline_requirements && !p.allow_missing_info,
        "wrong local policy"
    );
    let p = d.choose_revocation_policy(&public);
    assert!(
        p.check_revocation && !p.crl_allowed && p.enforce_baseline_requirements && p.allow_missing_info,
        "wrong public policy"
    );
    let mut out = vec![SignedCertificateTimestampAndStatus { status: SCT_STATUS_OK, ..Default::default() }];
    let none = Input::default();
    d.ct_verifier.verify(None, &none, &Input::from_static(&[1]), Time::default(), &mut out);
    assert!(
        out.is_empty() && !d.ct_policy_enforcer.is_ct_enabled() && !d.ct_policy_enforcer.is_log_data_timely(Time::default()),
        "default CT implementation should produce no SCTs"
    );
}

#[test]
fn test_pem_replacement_owns_its_certificates() {
    let (a, ca) = test_certificate("proxy");
    let (b, cb) = test_certificate("second");
    let mut bundle = [&a[..], &b, &a].join(&b'\n');
    let v = Verifier::new(Some(&bundle)).unwrap();
    // The caller can discard, overwrite or reuse its PEM storage.
    bundle.fill(0);
    for cert in [ca, cb] {
        let (_, err) = verify_directly(&v, create_from_der_cert_chain(&[cert]).as_ref(), "proxy.example", unix_time(DEC_19));
        assert_eq!(err, base::OK, "verification with overwritten source PEM");
    }
    assert!(Verifier::new(Some(b"")).is_err(), "empty explicit PEM restored defaults");
}

#[tokio::test]
async fn test_verify_isolation() {
    on_sequence(|runner| async move {
        let (a, ca) = test_certificate("proxy");
        let (b, cb) = test_certificate("second");
        let first = Verifier::new(Some(&a)).unwrap();
        let second = Verifier::new(Some(&b)).unwrap();
        const DAY: i64 = 86400;
        for (verifier, cert, name, when, want) in [
            (&first, &ca[..], "proxy.example", DEC_19, base::OK),
            (&first, &cb, "proxy.example", DEC_19, base::ERR_CERT_AUTHORITY_INVALID),
            (&second, &cb, "proxy.example", DEC_19, base::OK),
            (&second, &ca, "proxy.example", DEC_19, base::ERR_CERT_AUTHORITY_INVALID),
            (&second, &cb, "other.example", DEC_19, base::ERR_CERT_COMMON_NAME_INVALID),
            (&first, &ca, "proxy.example", DEC_19 + 10 * DAY, base::ERR_CERT_DATE_INVALID),
            (&first, &ca, "proxy.example", DEC_19 - 5 * DAY, base::ERR_CERT_DATE_INVALID),
            (&first, &ca[..30], "proxy.example", DEC_19, base::ERR_CERT_INVALID),
        ] {
            let (result, err) = verify_directly(verifier, create_from_der_cert_chain(&[cert]).as_ref(), name, unix_time(when));
            assert_eq!(err, want, "{name} status {:x}", result.cert_status);
            if err != base::OK {
                continue;
            }
            let verified_cert = result.verified_cert.as_ref().unwrap();
            assert!(
                !result.is_issued_by_known_root && verified_cert.cert_buffers.len() == 2 && verified_cert.cert_buffers[1][..] == *cert,
                "unexpected path"
            );
            assert!(
                result.crs_root_id == CRS_ROOT_ID_PRIVATELY_TRUSTED_ROOT
                    && result.policy_compliance == CTPolicyCompliance::ComplianceDetailsNotAvailable
                    && result.ct_requirement_status == CTRequirementsStatus::NotRequired
                    && result.scts.is_empty()
                    && result.cert_status & CERT_STATUS_REV_CHECKING_ENABLED == 0,
                "unexpected verification metadata: {result:?}"
            );
        }
        let now = unix_time(DEC_19);
        let peer = || create_from_der_cert_chain(&[&ca]);
        let verify = |ocsp: &'static [u8], at: Time| {
            let (first, runner, peer) = (first.clone(), runner.clone(), peer());
            async move { verify_cached_certificate(&first, &runner, peer, "proxy.example", ocsp, at).await.1 }
        };
        let tasks: Vec<_> = (0..32).map(|_| tokio::task::spawn_local(verify(&[], now))).collect();
        for task in tasks {
            assert_eq!(task.await.unwrap(), base::OK);
        }
        assert_eq!(first.cache.borrow().entries.len(), 1);
        for at in [unix_time(DEC_19 - 1), now + VERIFICATION_TTL] {
            assert_eq!(verify(&[], at).await, base::OK);
            for entry in first.cache.borrow().entries.values() {
                assert_eq!(entry.validity.verification_time, at, "cache survived clock change");
            }
        }
        assert_eq!(verify(&[1], now).await, base::OK);
        assert_eq!(first.cache.borrow().entries.len(), 2, "OCSP not in cache key");
    })
    .await;
}

#[tokio::test]
async fn test_request_params_key() {
    let mut seen = HashSet::from([[0; 32]]);
    for (chain, host, ocsp, sct) in [
        (vec![vec![1], vec![2]], "x", "", ""),
        (vec![vec![1, 2]], "x", "", ""),
        (vec![vec![2], vec![1]], "x", "", ""),
        (vec![vec![1], vec![2]], "y", "", ""),
        (vec![vec![1], vec![2]], "x", "a", ""),
        (vec![vec![1], vec![2]], "x", "", "a"),
    ] {
        let cert = X509Certificate { cert_buffers: chain.into_iter().map(Input::from).collect(), ..Default::default() };
        let key = RequestParams::new(Some(Arc::new(cert)), host, ocsp.as_bytes(), sct.as_bytes()).key;
        assert!(seen.insert(key), "missing or duplicate certificate cache key");
    }
    on_sequence(|runner| async move {
        let (pem, raw) = test_certificate("proxy");
        let v = Verifier::new(Some(&pem)).unwrap();
        for host in ["proxy.example", "bad.example", "proxy.example"] {
            let peer = create_from_der_cert_chain(&[&raw]);
            let (_, err) = verify_cached_certificate(&v, &runner, peer, host, &[], unix_time(DEC_19)).await;
            assert_eq!(err == base::OK, host == "proxy.example", "hostname {host:?}, err {err}");
        }
    })
    .await;
}

#[tokio::test]
async fn test_certificate_cache_owns_result_containers() {
    on_sequence(|runner| async move {
        let (roots, leaf) = test_certificate("proxy");
        let v = Verifier::new(Some(&roots)).unwrap();
        let peer = create_from_der_cert_chain(&[leaf]);
        for _ in 0..3 {
            let (mut result, err) =
                verify_cached_certificate(&v, &runner, peer.clone(), "proxy.example", &[], unix_time(DEC_19)).await;
            assert_eq!(err, base::OK);
            let verified_cert = Arc::make_mut(result.verified_cert.as_mut().unwrap());
            assert!(
                verified_cert.cert_buffers.len() == 2
                    && !verified_cert.cert_buffers[0].is_empty()
                    && result.public_key_hashes.len() == 2
                    && result.public_key_hashes[0] != [0; 32],
                "cached verification was modified by previous caller"
            );
            verified_cert.cert_buffers[0] = Input::default();
            result.public_key_hashes[0] = [0; 32];
        }
    })
    .await;
}

#[test]
fn test_enforced_name_constraints() {
    let hashes = [[
        0xa2, 0x2a, 0x88, 0x82, 0xba, 0x0c, 0xae, 0x9d, 0xf2, 0xc4, 0x5b, 0x15, 0xa6, 0x1e, 0xfd, 0xfd, 0x19, 0x6b, 0xb1, 0x09,
        0x19, 0xfd, 0xac, 0x77, 0x9b, 0xd6, 0x08, 0x66, 0xda, 0xa8, 0xd2, 0x88,
    ]];
    let mut subject = CertPrincipal::default();
    assert!(
        subject.parse_distinguished_name(
            &principal_name(&[principal_attribute(3, 12, b"A.EXAMPLE.COM"), principal_attribute(3, 12, b"invalid.example.org")]),
            pki::PrintableStringHandling::DefaultPrintableString
        ),
        "cannot parse subject"
    );
    let ip = [Input::from_static(&[127, 0, 0, 1])];
    assert!(
        !has_name_constraints_violation(&hashes, &subject.common_name, &[], &[])
            && has_name_constraints_violation(&hashes, b"invalid.example.org", &[], &[])
            && !has_name_constraints_violation(&hashes, b"invalid.example.org", &[], &ip)
            && has_name_constraints_violation(&hashes, &subject.common_name, &["example.com".to_owned()], &[]),
        "must use the first common name only in the absence of SANs"
    );
}

fn cert_with_validity(valid_start: i64, valid_expiry: i64) -> X509Certificate {
    X509Certificate { parsed: ParsedFields { valid_start, valid_expiry, ..Default::default() }, ..Default::default() }
}

#[test]
fn test_cert_validity_limits() {
    for (start, days) in
        [(1773532799, 398), (1773532800, 200), (1805068799, 200), (1805068800, 100), (1868227199, 100), (1868227200, 47)]
    {
        let expiry = start + days * 86400;
        assert!(!has_too_long_validity(&cert_with_validity(start, expiry)), "rejected {days} days at {start}");
        assert!(has_too_long_validity(&cert_with_validity(start, expiry + 1)), "accepted time exceeding {days} days at {start}");
    }
}

#[test]
fn test_cert_validity_calendar_edges() {
    for value in ["99991231235959Z", "99991231235960Z"] {
        let mut g = der::GeneralizedTime::default();
        let mut expiry = 0;
        assert!(
            der::parse_generalized_time(&Input::from_static(value.as_bytes()), &mut g)
                && der::generalized_time_to_posix_time(&g, &mut expiry),
            "bad GeneralizedTime {value:?}"
        );
        let mut start = expiry;
        assert!(!has_too_long_validity(&cert_with_validity(start, expiry)), "rejected equal times at {value}");
        start -= 47 * 86400;
        assert!(!has_too_long_validity(&cert_with_validity(start, expiry)), "rejected 47 days ending at {value}");
        start -= 1;
        assert!(has_too_long_validity(&cert_with_validity(start, expiry)), "accepted over 47 days ending at {value}");
    }
    for (start, expiry) in [(-11644473600, -11644473599), (-11644473601, -11644473600), (1, 0)] {
        assert!(
            has_too_long_validity(&cert_with_validity(start, expiry)),
            "accepted null or reversed interval [{start},{expiry}]"
        );
    }
}

#[test]
fn test_cert_verify_result_reset() {
    let mut r = CertVerifyResult::new();
    assert_eq!(r.crs_root_id, 0, "new result already has a root ID");
    r = CertVerifyResult {
        verified_cert: Some(Arc::default()),
        cert_status: CERT_STATUS_INVALID,
        is_issued_by_known_root: true,
        public_key_hashes: vec![[1; 32]],
        ocsp_result: pki::OCSPVerifyResult {
            response_status: pki::OCSPResponseStatus::Provided,
            revocation_status: pki::OCSPRevocationStatus::Revoked,
        },
        scts: vec![SignedCertificateTimestampAndStatus::default()],
        policy_compliance: CTPolicyCompliance::CompliesViaSCTs,
        ct_requirement_status: CTRequirementsStatus::RequirementsMet,
        crs_root_id: 42,
    };
    r.reset();
    assert!(
        r.verified_cert.is_none()
            && r.cert_status == 0
            && !r.is_issued_by_known_root
            && r.public_key_hashes.is_empty()
            && is_unchecked(&r)
            && r.scts.is_empty()
            && r.policy_compliance == CTPolicyCompliance::ComplianceDetailsNotAvailable
            && r.ct_requirement_status == CTRequirementsStatus::NotRequired,
        "incomplete Reset: {r:?}"
    );
    assert_eq!(r.crs_root_id, 42, "Reset changed crs_root_id");
}

/// A callback for paths that must not run one.
pub(super) fn unreachable_callback(message: &'static str) -> Box<dyn FnOnce(NetError)> {
    Box::new(move |_| panic!("{message}"))
}

/// Records the completions of several requests.
pub(super) type Completions = Rc<RefCell<Vec<usize>>>;
