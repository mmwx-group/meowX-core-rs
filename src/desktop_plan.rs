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
            for skip in list("route-exclude-address")? {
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
