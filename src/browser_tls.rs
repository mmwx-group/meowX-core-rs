//! 节点设了 `client-fingerprint`：用自己的 TLS 1.3（`chrome_tls`）发 Chrome 156 指纹的 ClientHello。
//! mihomo 认的指纹名一律发 Chrome 156（同 MeowX iOS 客户端：只做了 Chrome 这一份，照本机 Chrome 实抓复刻）；
//! 不认的名字照旧报错，免得写错了没人发现。
use crate::{chrome_tls, record_tls::Switch, transport::BoxStream};
use std::{io, sync::Arc};

/// mihomo（component/tls/utls.go）认的指纹名
const NAMES: [&str; 15] = [
    "chrome",
    "chrome_psk",
    "chrome_psk_shuffle",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
];

pub fn is_known(name: &str) -> bool {
    NAMES.contains(&name) || matches!(name, "chrome120" | "firefox120" | "safari16")
}

pub(crate) struct Browser {
    config: chrome_tls::Config,
}
impl Browser {
    pub fn new(config: chrome_tls::Config) -> Self {
        Self { config }
    }
    /// 同一个节点带上选好的 ECH 配置
    pub fn with_ech(&self, ech: Arc<crate::ech::ClientConfig>) -> Self {
        let mut config = self.config.clone();
        config.ech = Some(ech);
        Self { config }
    }
    /// `switch`：Vision / Miu 的直通开关，自己的 TLS 读写都按记录边界切
    pub async fn connect(&self, raw: BoxStream, switch: Option<Arc<Switch>>) -> io::Result<BoxStream> {
        Ok(Box::new(chrome_tls::connect(&self.config, raw, switch).await?))
    }
    /// 同 connect，但按调用方给的 ALPN 声明，并保留类型，好取协商结果（naive 要看 ALPN 与 ALPS）
    pub async fn negotiate(&self, raw: BoxStream, alpn: Vec<Vec<u8>>) -> io::Result<chrome_tls::Stream> {
        let mut config = self.config.clone();
        config.alpn = alpn;
        chrome_tls::connect(&config, raw, None).await
    }
}
