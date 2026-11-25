#[cfg(target_os = "android")]
mod android;
mod akile;
mod anytls;
mod carrier;
mod cert;
mod config;
mod control;
mod datagram;
mod direct_fetch;
#[cfg(any(target_os="linux", windows))] mod desktop;
#[cfg(any(target_os="linux", windows))] mod desktop_plan;
mod dns;
mod heap;
#[global_allocator]
static ALLOCATOR: heap::Counting = heap::Counting;
mod ech;
mod fake_ip;
mod firewall;
mod geodata;
mod group_health;
mod http_carrier;
mod hysteria2;
mod ingress;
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
mod reality;
mod record;
mod record_tls;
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
