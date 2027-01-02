/// Display name only. Keep existing crate, library and IPC identifiers stable.
pub const DISPLAY_NAME: &str = "Trill";

mod akile;
mod mkcloud;
#[cfg(target_os = "android")]
mod android;
mod anytls;
mod bounded_map;
mod carrier;
mod cert;
mod clock;
mod config;
mod control;
mod crypto_bench;
mod datagram;
mod delay_batch;
#[cfg(any(target_os = "linux", windows))]
mod desktop;
#[cfg(any(target_os = "linux", windows))]
mod desktop_plan;
#[cfg(windows)]
mod desktop_windows_route;
#[cfg(any(windows, test))]
mod desktop_helper;
mod direct_fetch;
mod dns;
mod download;
mod browser_tls;
mod chrome_hello;
mod chrome_tls;
mod dns_trace;
mod failure_log;
mod event_log;
mod profile_fields;
mod quic_path;
mod flow_context;
mod heap;
mod sniff;
#[global_allocator]
static ALLOCATOR: heap::Counting = heap::Counting;
mod ech;
mod fake_ip;
mod firewall;
#[cfg(all(target_os = "linux", feature = "gateway"))]
pub mod gateway;
#[cfg(target_os = "linux")]
mod linux_proxy;
mod geodata;
mod group_health;
mod chain_health;
mod smart_sites;
mod http_carrier;
mod hysteria2;
mod ingress;
mod icmp;
mod ip_stack;
mod inner_tls;
mod ipv4_fragments;
mod ipv6_packets;
mod mesh_dns;
mod mesh_inbound;
mod mesh_socket;
mod mieru;
mod naive;
mod miu;
mod miu_uou;
mod miu_wire;
mod mrs;
mod nat;
mod obfs;
mod shadow_tls;
mod observe;
mod outbound;
mod panel;
mod panel_wire;
mod provider_dns;
mod provider_http;
mod provider_nodes;
mod providers;
mod providers_health;
mod reality;
mod record;
mod record_reader;
mod record_tls;
mod cooperative_read;
mod relay;
#[cfg(target_os = "linux")]
mod splice;
mod ruleset;
mod runtime;
mod shadowsocks;
mod smux;
mod snell;
mod socket;
mod speed_http;
mod speedtest;
mod ssh;
mod subscription;
mod tailscale;
mod udp;
mod udp_batch;
mod vision;
mod vless_encryption;
mod vmess;
mod wireguard;
mod xhttp;
mod xwan;
mod yaml;

#[cfg(test)]
mod tests;
mod tls_stream;
mod transport;
mod tv_pair;

#[cfg(test)]
mod interop;

#[cfg(test)]
mod play_tests;

#[cfg(test)]
mod benches;

#[cfg(test)]
mod provider_tests;

/// 连接登记表、控制面状态、fake-ip 等是整个进程共用的，而用例并行跑：别的用例 `shutdown` / `closeConnections` 会关掉
/// 登记表里的所有连接。会登记连接（经 `observe::Traffic`，含 `udp::Hub`、`ingress`）或改动这些状态的用例都要先拿这把锁
#[cfg(test)]
pub(crate) static CONNECTION_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 模糊测试入口（fuzz/ 下的目标调用），只在 cargo fuzz 传入 --cfg fuzzing 时编译。
/// 覆盖来自订阅和用户输入、不可信的解析：规则行、分享链接、整份配置。
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    pub fn rule_line(line: &str) {
        let _ = crate::ruleset::fields(line);
        let _ = crate::ruleset::Test::parse_with(line, &Default::default(), 0);
    }
    pub fn share_links(data: &[u8]) {
        let _ = crate::provider_nodes::decode(&serde_json::Value::Null, Some(data));
    }
    pub fn config(data: &[u8]) {
        let _ = crate::config::Config::parse(data);
    }
}
