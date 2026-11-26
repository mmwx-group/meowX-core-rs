mod akile;
#[cfg(target_os = "android")]
mod android;
mod anytls;
mod bounded_map;
mod carrier;
mod cert;
mod config;
mod control;
mod datagram;
#[cfg(any(target_os = "linux", windows))]
mod desktop;
#[cfg(any(target_os = "linux", windows))]
mod desktop_plan;
mod direct_fetch;
mod dns;
mod browser_tls;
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
mod mesh_socket;
mod mieru;
mod miu;
mod mrs;
mod nat;
mod obfs;
mod shadow_tls;
mod observe;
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
mod ruleset;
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
mod vision;
mod vless_encryption;
mod vmess;
mod wireguard;
mod xhttp;

#[cfg(test)]
mod tests;
mod transport;

#[cfg(test)]
mod interop;

#[cfg(test)]
mod provider_tests;

#[cfg(test)]
pub(crate) static CONNECTION_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());
