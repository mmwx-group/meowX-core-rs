//! 性能基准。平时 cargo test 不跑，需要时：
//! cargo test --release --locked bench_ -- --ignored --nocapture
use crate::config::Config;
use std::time::Instant;

/// 6000 条域名规则（夹杂少量非域名规则）下每次分流决策的耗时
#[test]
#[ignore]
fn bench_rule_match() {
    let mut lines = Vec::new();
    for i in 0..6000 {
        lines.push(match i % 50 {
            0 => "'DST-PORT,1,DIRECT'".to_owned(),
            1..=20 => format!("'DOMAIN,host{i}.example{}.com,DIRECT'", i % 97),
            _ => format!("'DOMAIN-SUFFIX,site{i}.net,REJECT'"),
        });
    }
    let yaml = format!("rules: [{}, 'IP-CIDR,10.0.0.0/8,DIRECT', 'MATCH,DIRECT']", lines.join(", "));
    let cfg = Config::parse(yaml.as_bytes()).unwrap();
    let hosts: Vec<String> = (0..1000)
        .map(|i| match i % 3 {
            0 => format!("a.b.site{}.net", i * 7),
            1 => format!("host{}.example{}.com", i * 5, (i * 5) % 97),
            _ => format!("miss{i}.unknown.org"),
        })
        .collect();
    let (src, dst) = ("10.0.0.1:40000".parse().unwrap(), "198.51.100.1:443".parse().unwrap());
    let rounds = 200;
    let t = Instant::now();
    for _ in 0..rounds {
        for h in &hosts {
            std::hint::black_box(cfg.decide_http(src, dst, false, h, None, false, true));
        }
    }
    let per = t.elapsed().as_nanos() as f64 / (rounds * hosts.len()) as f64;
    println!("bench_rule_match: {per:.0} ns/决策（6000 条规则）");
}

/// Shadowsocks 等记录层的 AEAD 加密吞吐（16 KiB 记录）
#[test]
#[ignore]
fn bench_record_seal() {
    for (name, alg) in [("aes-128-gcm", &ring::aead::AES_128_GCM), ("chacha20-poly1305", &ring::aead::CHACHA20_POLY1305)] {
        let key = vec![1u8; alg.key_len()];
        let mut cipher = crate::record::Cipher::stream(alg, &key).unwrap();
        let mut record = vec![7u8; 16 * 1024 + 16];
        let total = 256usize << 20;
        let t = Instant::now();
        for _ in 0..total / (16 * 1024) {
            cipher.seal_record_part(&mut record, &[]).unwrap();
        }
        println!("bench_record_seal {name}: {:.0} MB/s", 256.0 / t.elapsed().as_secs_f64());
    }
}
