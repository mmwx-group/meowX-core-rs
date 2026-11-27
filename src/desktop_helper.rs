//! Windows 辅助服务（meowx-helper.exe）与内核共用的约定：名字、目录、请求签名、版本比对。
//! 做法同 Bettbox / FlClash 的 HelperService：装一次（一次 UAC）后以 SYSTEM 常驻，应用开 TUN 时经本机命名管道
//! 请它拉起 TUN 组件，之后每次连接都不用再提权、不弹 UAC。
//!
//! 服务从 Program Files 下自己的目录运行，不从应用目录运行：便携版放在用户自己能写的目录里，SYSTEM 服务直接跑
//! 那里的程序等于谁都能替换掉它。安装时把服务程序、TUN 组件、wintun.dll 复制过去，应用升级后文件对不上就重装。
#![allow(dead_code)]
use ring::{digest, hmac};
use std::{
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const SERVICE_NAME: &str = "MeowXRustHelper";
pub const DISPLAY_NAME: &str = "MeowX Rust Helper";
pub const PIPE: &str = r"\\.\pipe\MeowXRustHelper";
pub const DIR_NAME: &str = "MeowXRust Helper";
pub const HELPER_EXE: &str = "meowx-helper.exe";
pub const TUN_EXE: &str = "meowx-tun.exe";
/// 安装时从应用目录复制、版本比对时逐个比较的文件
pub const FILES: [&str; 3] = [HELPER_EXE, TUN_EXE, "wintun.dll"];
pub const KEY_FILE: &str = "auth.key";
/// 请求里的时间戳和服务本机时间最多差多少秒
pub const TIME_WINDOW: u64 = 60;

/// C:\Program Files\MeowXRust Helper
pub fn install_dir() -> PathBuf {
    let base = std::env::var_os("ProgramW6432")
        .or_else(|| std::env::var_os("ProgramFiles"))
        .unwrap_or_else(|| r"C:\Program Files".into());
    PathBuf::from(base).join(DIR_NAME)
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn message(ts: u64, port: u16, token: &str) -> String {
    format!("tun:{ts}:{port}:{token}")
}
/// 请求签名：HMAC-SHA256(密钥, "tun:时间戳:端口:令牌")
pub fn sign(key: &[u8], ts: u64, port: u16, token: &str) -> String {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hex(hmac::sign(&k, message(ts, port, token).as_bytes()).as_ref())
}
pub fn verify(key: &[u8], ts: u64, port: u16, token: &str, sig: &str) -> bool {
    let Some(sig) = unhex(sig) else { return false };
    if now().abs_diff(ts) > TIME_WINDOW {
        return false;
    }
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&k, message(ts, port, token).as_bytes(), &sig).is_ok()
}
/// 令牌：64 位十六进制（同 TUN 组件自己的校验）
pub fn valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn read_key(dir: &Path) -> io::Result<Vec<u8>> {
    let text = std::fs::read_to_string(dir.join(KEY_FILE))?;
    unhex(text.trim())
        .filter(|k| k.len() >= 32)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "辅助服务的密钥无效"))
}

fn file_digest(path: &Path) -> Option<Vec<u8>> {
    let bytes = std::fs::read(path).ok()?;
    Some(digest::digest(&digest::SHA256, &bytes).as_ref().to_vec())
}
/// 安装目录里的文件和应用目录里的是不是同一份（应用升级后对不上就要重装服务）
pub fn installed_matches(app_dir: &Path) -> bool {
    let dir = install_dir();
    dir.join(KEY_FILE).is_file()
        && FILES.iter().all(|f| {
            let installed = file_digest(&dir.join(f));
            installed.is_some() && installed == file_digest(&app_dir.join(f))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_request_verifies_and_rejects_tampering() {
        let key = [7u8; 32];
        let token = "a".repeat(64);
        let ts = now();
        let sig = sign(&key, ts, 50123, &token);
        assert!(verify(&key, ts, 50123, &token, &sig));
        assert!(!verify(&key, ts, 50124, &token, &sig), "换了端口");
        assert!(!verify(&[8u8; 32], ts, 50123, &token, &sig), "换了密钥");
        assert!(!verify(&key, ts - TIME_WINDOW - 5, 50123, &token, &sign(&key, ts - TIME_WINDOW - 5, 50123, &token)), "过期");
        assert!(!verify(&key, ts, 50123, &token, "zz"), "签名不是十六进制");
        assert!(valid_token(&token) && !valid_token("abc") && !valid_token(&"g".repeat(64)));
        assert_eq!(unhex(&hex(&[0, 1, 254, 255])).unwrap(), vec![0, 1, 254, 255]);
    }
}
