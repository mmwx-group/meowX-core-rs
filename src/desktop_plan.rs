use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub const NAME: &str = "MeowX-Tun";
pub const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
pub const LOCAL6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    #[serde(default)]
    pub strict_route: bool,
    pub mtu: u16,
    pub ipv6: bool,
    pub routes: Vec<IpNet>,
}
/// 系统总有更具体路由的网段（回环、链路本地）和组播。排除项落在这些网段里的不用拆路由：系统本来就不会把它们交给
/// 隧道，拆了反而贵——`::1/128` 一项就要从 `::/0` 拆出 128 条，逐条 netsh 要二三十秒。组播一律排除：
/// Windows 建网卡时自己会加 `ff00::/8`、`224.0.0.0/4`，再加同前缀的路由报「对象已存在」，整个 TUN 起不来
const SYSTEM_ROUTED: [&str; 3] = ["127.0.0.0/8", "::1/128", "fe80::/10"];
const MULTICAST: [&str; 2] = ["224.0.0.0/4", "ff00::/8"];
fn exclusions(listed: Vec<IpNet>) -> Vec<IpNet> {
    let covered: Vec<IpNet> = SYSTEM_ROUTED.iter().chain(&MULTICAST).map(|s| s.parse().unwrap()).collect();
    let mut out: Vec<IpNet> = listed.into_iter().filter(|n| !covered.iter().any(|c| c.contains(n))).collect();
    out.extend(MULTICAST.iter().map(|s| s.parse::<IpNet>().unwrap()));
    out
}
impl Plan {
    #[allow(dead_code)]
    pub fn read(raw: &serde_json::Value) -> io::Result<Self> {
        let tun = &raw["tun"];
        let list = |name: &str| -> io::Result<Vec<IpNet>> {
            tun[name]
                .as_array()
                .into_iter()
                .flatten()
                .map(|v| v.as_str().unwrap_or("").parse().map_err(io::Error::other))
                .collect()
        };
        let ipv6 = raw["ipv6"].as_bool().unwrap_or(true);
        let mut routes = list("route-address")?;
        if tun["auto-route"].as_bool() == Some(false) {
            routes.clear();
        } else {
            if routes.is_empty() {
                routes.push(IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap());
                if ipv6 {
                    routes.push(IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).unwrap());
                }
            }
            routes.retain(|n| ipv6 || n.addr().is_ipv4());
            for skip in exclusions(list("route-exclude-address")?) {
                let mut pending = std::mem::take(&mut routes);
                while let Some(net) = pending.pop() {
                    if skip.contains(&net) {
                        continue;
                    }
                    if net.contains(&skip) {
                        pending.extend(
                            net.subnets(net.prefix_len() + 1)
                                .map_err(io::Error::other)?,
                        );
                    } else {
                        routes.push(net);
                    }
                    if routes.len() + pending.len() > 4096 {
                        return Err(io::Error::other("too many TUN routes"));
                    }
                }
            }
            routes = IpNet::aggregate(&routes);
        }
        let strict_route = tun["strict-route"] == true && tun["auto-route"] != false;
        #[cfg(windows)]
        if strict_route {
            let dns = IpAddr::V4(Ipv4Addr::new(192,0,0,53));
            if !routes.iter().any(|n|n.contains(&dns)) {routes.push(IpNet::from(dns));}
        }
        Ok(Self {
            strict_route,
            mtu: tun["mtu"].as_u64().unwrap_or(1500).clamp(1280, 65535) as u16,
            ipv6,
            routes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 客户端缺省的排除列表：不拆出系统自带的组播路由（Windows 上会「对象已存在」），也不因为 ::1/128 拆出一百多条
    #[test]
    fn default_exclusions_stay_small_and_skip_system_routes() {
        let raw = serde_json::json!({"ipv6": true, "tun": {"auto-route": true, "route-exclude-address": [
            "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fd00::/8", "fe80::/10"]}});
        let plan = Plan::read(&raw).unwrap();
        assert!(plan.routes.len() <= 64, "{} routes", plan.routes.len());
        for system in ["ff00::/8", "224.0.0.0/4"] {
            let system: IpNet = system.parse().unwrap();
            assert!(!plan.routes.iter().any(|r| r.contains(&system) || system.contains(r)), "{system} in {:?}", plan.routes);
        }
        // 受限广播落在 240.0.0.0/4 里，单独挖掉要多拆二十几条；系统自带的 /32 更具体，只要不加同前缀的就不冲突
        assert!(!plan.routes.contains(&"255.255.255.255/32".parse().unwrap()), "{:?}", plan.routes);
        for routed in ["8.8.8.8", "2001:4860::8888", "1.1.1.1"] {
            let ip: IpAddr = routed.parse().unwrap();
            assert!(plan.routes.iter().any(|r| r.contains(&ip)), "{ip} not routed");
        }
        for kept in ["10.1.2.3", "192.168.1.1", "fd00::1"] {
            let ip: IpAddr = kept.parse().unwrap();
            assert!(!plan.routes.iter().any(|r| r.contains(&ip)), "{ip} routed");
        }
    }
}
