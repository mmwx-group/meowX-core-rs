//! 单核加密速度：老电视多是 64 位芯片跑 32 位系统，能不能用上芯片的 AES 指令决定了吞吐上限，只能在真机上量。
//! 两条路都量：TCP 类协议的记录层走 BoringSSL（`Cipher::stream`），QUIC 与其余走 ring（`Cipher::new`）。
use crate::record::Cipher;
use ring::aead;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// 与 TLS 记录的上限相同
const RECORD: usize = 16 * 1024;

/// 每种算法连续加密 `ms` 毫秒，返回 MB/s（10^6 字节）
pub fn run(ms: u64) -> Value {
    let span = Duration::from_millis(ms.clamp(50, 2000));
    let mut out = serde_json::Map::new();
    for (name, algorithm, key) in [
        ("aes-128-gcm", &aead::AES_128_GCM, 16),
        ("aes-256-gcm", &aead::AES_256_GCM, 32),
        ("chacha20-poly1305", &aead::CHACHA20_POLY1305, 32),
    ] {
        let key = vec![7u8; key];
        out.insert(
            name.to_owned(),
            json!({
                "boring": Cipher::stream(algorithm, &key).ok().and_then(|c| rate(c, span)),
                "ring": Cipher::new(algorithm, &key).ok().and_then(|c| rate(c, span)),
            }),
        );
    }
    Value::Object(out)
}

fn rate(mut cipher: Cipher, span: Duration) -> Option<u64> {
    let mut record = vec![0u8; RECORD + 16];
    let start = Instant::now();
    let mut bytes = 0u64;
    loop {
        for _ in 0..8 {
            cipher.seal_record_part(&mut record, &[]).ok()?;
            bytes += RECORD as u64;
        }
        let spent = start.elapsed();
        if spent >= span {
            return Some((bytes as f64 / spent.as_secs_f64() / 1e6).round() as u64);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reports_every_cipher_on_both_backends() {
        let report = super::run(50);
        for name in ["aes-128-gcm", "aes-256-gcm", "chacha20-poly1305"] {
            for backend in ["boring", "ring"] {
                assert!(report[name][backend].as_u64().is_some_and(|n| n > 0), "{name} {backend}: {report}");
            }
        }
    }
}
