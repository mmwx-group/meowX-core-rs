use crate::config::invalid;
use serde_json::Value;
use std::{fs, io, net::SocketAddr};

pub(crate) fn number(v: &Value) -> io::Result<u32> {
    if v.is_null() {
        return Ok(0);
    }
    if let Some(num) = v.as_u64() {
        return u32::try_from(num).map_err(|_| invalid("number out of range"));
    }
    let text = v.as_str().ok_or(invalid("expected integer"))?.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => text.parse(),
    }
    .map_err(|_| invalid("invalid integer"))
}
pub(crate) fn address(v: &Value) -> io::Result<Option<SocketAddr>> {
    if v.is_null() || v == "" {
        return Ok(None);
    }
    let s = v
        .as_str()
        .ok_or(invalid("invalid listener address"))?
        .trim();
    let addr = if let Some(port) = s.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else {
        s.to_owned()
    };
    let addr: SocketAddr = addr
        .parse()
        .map_err(|_| invalid("listener must use IP:port"))?;
    if addr.port() == 0 {
        return Err(invalid("listener port must be positive"));
    }
    Ok(Some(addr))
}
pub(crate) fn routing_mark(raw: &Value, tproxy: u16) -> io::Result<u32> {
    let mark = if tproxy != 0 && raw["routing-mark"].is_null() {
        666
    } else {
        number(&raw["routing-mark"])?
    };
    if tproxy != 0 && mark == 0 {
        return Err(invalid("tproxy-port requires a nonzero routing-mark"));
    }
    Ok(mark)
}
pub(crate) fn bootstrap(raw: &Value, dns: Option<SocketAddr>) -> io::Result<String> {
    let mut upstream = Vec::new();
    for item in ["default-nameserver", "nameserver"] {
        if let Some(list) = raw["dns"][item].as_array() {
            for s in list.iter().filter_map(Value::as_str) {
                let value = s.strip_prefix("udp://").unwrap_or(s);
                let addr = value
                    .parse::<SocketAddr>()
                    .ok()
                    .or_else(|| value.parse().ok().map(|ip| SocketAddr::new(ip, 53)));
                if let Some(addr) = addr {
                    if dns.is_some_and(|listen| {
                        listen.port() == addr.port()
                            && (addr.ip() == listen.ip()
                                || (listen.ip().is_unspecified() && addr.ip().is_loopback()))
                    }) {
                        return Err(invalid("DNS points back to its own listener"));
                    }
                    if !addr.ip().is_loopback() && !addr.ip().is_unspecified() {
                        upstream.push(addr.to_string())
                    }
                }
            }
        }
    }
    // Never fall back to the system resolver inside an AdGuard -> core DNS chain.
    // If the profile only contains DoH endpoints, use non-loopback resolv.conf servers.
    if upstream.is_empty() {
        for line in fs::read_to_string("/etc/resolv.conf")
            .unwrap_or_default()
            .lines()
        {
            let mut fields = line.split_whitespace();
            if fields.next() != Some("nameserver") {
                continue;
            }
            if let Some(ip) = fields
                .next()
                .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
            {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    upstream.push(ip.to_string())
                }
            }
        }
    }
    Ok(upstream.join(","))
}
