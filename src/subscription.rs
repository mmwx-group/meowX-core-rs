use crate::config::invalid;
use age::{secrecy::ExposeSecret, x25519};
use serde_json::{json, Value};
use std::io::{self, Read};

pub fn keys() -> Value {
    let id = x25519::Identity::generate();
    json!({"secret-key":id.to_string().expose_secret(),"public-key":id.to_public().to_string()})
}
fn identities(keys: &str) -> io::Result<Vec<x25519::Identity>> {
    let ids = keys
        .lines()
        .map(str::trim)
        .filter(|v| !v.is_empty() && !v.starts_with('#'))
        .map(|v| v.parse().map_err(|_| invalid("无效的 age X25519 私钥")))
        .collect::<io::Result<Vec<_>>>()?;
    if ids.is_empty() {
        return Err(invalid("缺少 age 私钥"));
    }
    Ok(ids)
}
pub fn public(keys: &str) -> io::Result<String> {
    Ok(identities(keys)?[0].to_public().to_string())
}
pub fn encrypted(b: &[u8]) -> bool {
    b.starts_with(b"age-encryption.org/v1") || b.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
}
pub fn decrypt(data: &[u8], keys: &str) -> io::Result<Vec<u8>> {
    let ids = identities(keys)?;
    let dec = age::Decryptor::new(age::armor::ArmoredReader::new(data))
        .map_err(|_| invalid("age 数据格式无效"))?;
    let reader = dec
        .decrypt(ids.iter().map(|id| id as &dyn age::Identity))
        .map_err(|_| invalid("age 私钥与文件不匹配"))?;
    let mut output = Vec::new();
    reader
        .take((4 << 20) + 1)
        .read_to_end(&mut output)
        .map_err(|_| invalid("age 订阅解密失败"))?;
    if output.len() > 4 << 20 {
        return Err(invalid("订阅超过 4 MiB"));
    }
    Ok(output)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn authenticated_profile_round_trip() {
        let key = keys();
        let sk = key["secret-key"].as_str().unwrap();
        let pk = public(sk).unwrap();
        assert_eq!(pk, key["public-key"]);
        let recipient: x25519::Recipient = pk.parse().unwrap();
        let enc =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .unwrap();
        let mut buf = Vec::new();
        let mut writer = enc.wrap_output(&mut buf).unwrap();
        writer.write_all(b"rules: [MATCH,DIRECT]").unwrap();
        writer.finish().unwrap();
        assert_eq!(decrypt(&buf, sk).unwrap(), b"rules: [MATCH,DIRECT]");
        assert!(decrypt(&buf, keys()["secret-key"].as_str().unwrap()).is_err());
    }
}
