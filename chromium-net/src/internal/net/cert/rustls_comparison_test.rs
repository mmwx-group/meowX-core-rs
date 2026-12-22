// Go 里没有这个文件：同一条链分别交给本模块与内核现有的 rustls 路径（src/transport.rs：标准校验器 + webpki-roots），
// 对照两边的结论；本模块的完整结果（状态位、选中的路径、根编号）另外与 Go 基线对摘要。
// 数据：testdata/public_chains.pem（公网站点，2026-12-22 抓取）、testdata/negative_chains.pem（tools/gen_negative_chains.py）。

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Arc;

use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::RootCertStore;

use super::cert_verify_proc_test::{unix_time, verify_directly};
use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha::sha256;
use crate::internal::boringssl::pki;
use crate::internal::net::base::{self, NetError};

/// 2026-12-22 12:30:00 UTC，抓取公网链的时间。
const CAPTURED: i64 = 1797942600;

type Chain = Vec<Vec<u8>>;

fn read_testdata(name: &str) -> String {
    std::fs::read_to_string(format!("{}/src/internal/net/cert/testdata/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn decode(pem: &str) -> Chain {
    pki::pem_decode(pem.as_bytes(), &["CERTIFICATE"]).into_iter().map(|token| token.data).collect()
}

/// 主机名与它发来的链，叶子在前。
fn public_chains() -> Vec<(String, Chain)> {
    let text = read_testdata("public_chains.pem");
    let certs = decode(&text);
    let headers = text.lines().filter_map(|line| line.strip_prefix("# ")).filter(|line| line.is_ascii());
    headers
        .map(|line| {
            let mut fields = line.split(' ');
            let host = fields.next().unwrap().to_owned();
            (host, fields.map(|index| certs[index.parse::<usize>().unwrap()].clone()).collect())
        })
        .collect()
}

/// 名字与链，叶子在前、根在最后。
fn negative_chains() -> BTreeMap<String, Chain> {
    let text = read_testdata("negative_chains.pem");
    let sections = text.split("# ").filter_map(|section| section.split_once('\n'));
    sections.map(|(name, pem)| (name.to_owned(), decode(pem))).collect()
}

#[allow(deprecated)] // 内核用的就是 ring provider
fn verify_with_rustls(roots: RootCertStore, chain: &[Vec<u8>], host: &str) -> Result<(), rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap();
    let chain: Vec<CertificateDer> = chain.iter().map(|der| CertificateDer::from(der.as_slice())).collect();
    let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(CAPTURED as u64));
    let name = ServerName::try_from(host).unwrap();
    verifier.verify_server_cert(&chain[0], &chain[1..], &name, &[], now).map(|_| ())
}

fn mozilla_roots() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

fn verify(v: &Verifier, chain: &[Vec<u8>], host: &str) -> (CertVerifyResult, NetError) {
    verify_directly(v, create_from_der_cert_chain(chain).as_ref(), host, unix_time(CAPTURED))
}

/// 两个校验器都只信任 `root` 时的结论。
fn verify_with_root(root: &[u8], chain: &[Vec<u8>], host: &str) -> (CertVerifyResult, NetError, Result<(), rustls::Error>) {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(root)).unwrap();
    let v = Verifier::new(Some(pki::pem_encode(root, "CERTIFICATE").as_bytes())).unwrap();
    let (result, err) = verify(&v, chain, host);
    (result, err, verify_with_rustls(roots, chain, host))
}

#[test]
fn test_public_chains_match_rustls() {
    let v = Verifier::new(None).unwrap();
    let chains = public_chains();
    let (mut accepted, mut rejected) = (0, Vec::new());
    for (host, chain) in &chains {
        let (result, err) = verify(&v, chain, host);
        let rustls = verify_with_rustls(mozilla_roots(), chain, host);
        assert_eq!(err == base::OK, rustls.is_ok(), "{host}: {}, rustls {rustls:?}", base::error_to_string(err));
        if err == base::OK {
            accepted += 1;
            assert!(result.is_issued_by_known_root, "{host}");
        } else {
            rejected.push((host.as_str(), err));
        }
        // 同一条链换个主机名，两边都要拒绝。
        let (result, _) = verify(&v, chain, "other.example.net");
        assert!(result.cert_status & CERT_STATUS_COMMON_NAME_INVALID != 0, "{host}");
        assert!(verify_with_rustls(mozilla_roots(), chain, "other.example.net").is_err(), "{host}");
    }
    assert_eq!(accepted, chains.len() - rejected.len());
    assert_eq!(
        rejected,
        [
            ("expired.badssl.com", base::ERR_CERT_DATE_INVALID),
            // 根已移出两边的信任库
            ("global-root-ca.chain-demos.digicert.com", base::ERR_CERT_AUTHORITY_INVALID),
            ("incomplete-chain.badssl.com", base::ERR_CERT_AUTHORITY_INVALID),
            ("no-subject.badssl.com", base::ERR_CERT_DATE_INVALID),
            ("self-signed.badssl.com", base::ERR_CERT_AUTHORITY_INVALID),
            ("sha1-2017.badssl.com", base::ERR_CERT_INVALID),
            ("sha1-intermediate.badssl.com", base::ERR_CERT_AUTHORITY_INVALID),
            ("superfish.badssl.com", base::ERR_CERT_AUTHORITY_INVALID),
            ("www.sberbank.ru", base::ERR_CERT_AUTHORITY_INVALID),
        ]
    );
}

/// 已知的差别：Chrome 根证书库把一些常用的中间证书（WR2、WE1、E7、R12…）直接列为信任锚，
/// 服务器漏发中间证书时 Chromium 仍能校验，rustls 不能。
#[test]
fn test_leaf_only_chains_differ_from_rustls() {
    let v = Verifier::new(None).unwrap();
    let mut accepted = Vec::new();
    for (host, chain) in public_chains() {
        let (_, err) = verify(&v, &chain[..1], &host);
        assert!(verify_with_rustls(mozilla_roots(), &chain[..1], &host).is_err(), "{host}");
        if err == base::OK {
            accepted.push(host);
        }
    }
    let expected = [
        "dns.google",
        "good.gsr4.demosite.pki.goog",
        "good.gtsr1.demosite.pki.goog",
        "good.gtsr4.demosite.pki.goog",
        "www.cloudflare.com",
        "www.google.com",
    ];
    assert_eq!(accepted, expected);
}

#[test]
fn test_negative_chains_match_rustls() {
    let chains = negative_chains();
    let expected = [
        ("client_auth_intermediate", base::ERR_CERT_INVALID),
        ("client_auth_leaf", base::ERR_CERT_INVALID),
        ("common_name_only", base::ERR_CERT_COMMON_NAME_INVALID),
        ("expired_intermediate", base::ERR_CERT_DATE_INVALID),
        ("expired_leaf", base::ERR_CERT_DATE_INVALID),
        ("good", base::OK),
        ("good_ip", base::OK),
        ("good_rsa", base::OK),
        ("intermediate_not_ca", base::ERR_CERT_INVALID),
        ("missing_intermediate", base::ERR_CERT_AUTHORITY_INVALID),
        ("name_constraints_excluded", base::ERR_CERT_INVALID),
        ("name_constraints_permitted", base::ERR_CERT_INVALID),
        ("name_constraints_satisfied", base::OK),
        ("not_yet_valid_leaf", base::ERR_CERT_DATE_INVALID),
        ("path_length_exceeded", base::ERR_CERT_INVALID),
        ("path_length_satisfied", base::OK),
        ("rsa1024_intermediate", base::OK),
        ("rsa768_intermediate", base::ERR_CERT_WEAK_KEY),
        ("sha1_ecdsa_leaf", base::ERR_CERT_INVALID),
        ("sha1_intermediate", base::ERR_CERT_INVALID),
        ("sha1_rsa_leaf", base::ERR_CERT_INVALID),
        ("unknown_critical_extension", base::ERR_CERT_INVALID),
        ("wrong_issuer_key", base::ERR_CERT_AUTHORITY_INVALID),
    ];
    assert_eq!(chains.len(), expected.len());
    for (name, want) in expected {
        let (root, chain) = chains[name].split_last().unwrap();
        let host = if name == "good_ip" { "192.0.2.1" } else { "proxy.example" };
        let (_, err, rustls) = verify_with_root(root, chain, host);
        assert_eq!(err, want, "{name}: {}", base::error_to_string(err));
        // 唯一的差别：Chromium 的 RSA 下限是 1024 位，ring 只验 2048 位以上的签名。
        let rustls_differs = name == "rsa1024_intermediate";
        assert_eq!((err == base::OK) != rustls.is_ok(), rustls_differs, "{name}: rustls {rustls:?}");
    }

    let (root, chain) = chains["good"].split_last().unwrap();
    let (_, err, rustls) = verify_with_root(root, chain, "other.example");
    assert!(err == base::ERR_CERT_COMMON_NAME_INVALID && rustls.is_err(), "hostname mismatch");
    let (_, err, rustls) = verify_with_root(chains["good_rsa"].last().unwrap(), chain, "proxy.example");
    assert!(err == base::ERR_CERT_AUTHORITY_INVALID && rustls.is_err(), "untrusted root");
    let mut tampered = chain.to_vec();
    *tampered[0].last_mut().unwrap() ^= 1;
    let (_, err, rustls) = verify_with_root(root, &tampered, "proxy.example");
    assert!(err == base::ERR_CERT_AUTHORITY_INVALID && rustls.is_err(), "tampered signature");
}

fn hex(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn result_line(v: &Verifier, chain: &[Vec<u8>], host: &str) -> String {
    let (r, err) = verify(v, chain, host);
    let cert_buffers = &r.verified_cert.as_ref().unwrap().cert_buffers;
    let mut data: Vec<u8> = cert_buffers.iter().flat_map(|der| der.to_vec()).collect();
    data.extend(r.public_key_hashes.as_flattened());
    format!(
        "{host}|{err}|{:x}|{}|{}|{}|{}|{}|{}",
        r.cert_status,
        r.crs_root_id,
        r.is_issued_by_known_root,
        cert_buffers.len(),
        r.ocsp_result.response_status as u8,
        r.ocsp_result.revocation_status as u8,
        hex(&sha256(&data)),
    )
}

/// 期望的摘要由 Go 基线对同一批数据算出。
#[test]
fn test_chain_results_match_go() {
    let v = Verifier::new(None).unwrap();
    let mut lines = String::new();
    for (host, chain) in public_chains() {
        lines += &(result_line(&v, &chain, &host) + "\n");
    }
    let text = read_testdata("negative_chains.pem");
    for (name, pem) in text.split("# ").filter_map(|section| section.split_once('\n')) {
        let chain = decode(pem);
        let (root, chain) = chain.split_last().unwrap();
        let v = Verifier::new(Some(pki::pem_encode(root, "CERTIFICATE").as_bytes())).unwrap();
        let host = if name == "good_ip" { "192.0.2.1" } else { "proxy.example" };
        lines += &format!("{name} {}\n", result_line(&v, chain, host));
    }
    assert_eq!(hex(&sha256(lines.as_bytes())), RESULTS_DIGEST);
}

const RESULTS_DIGEST: &str = "d66356912010a2ba7bc8186d654cd4592c2d1155be031d5a40e77bfdca91b636";
