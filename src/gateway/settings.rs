use crate::{config::invalid, control};
use serde_json::{json, Value};
use std::{env, fs, io, net::SocketAddr, path::PathBuf};

pub(super) struct Args {
    pub home: PathBuf,
    pub path: PathBuf,
    pub test: bool,
    controller: Option<String>,
    secret: Option<String>,
}

impl Args {
    pub fn parse() -> io::Result<Option<Self>> {
        let mut args = env::args().skip(1);
        let mut home = env::var_os("CLASH_HOME_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or(env::current_dir()?);
        let mut file = env::var_os("CLASH_CONFIG_FILE")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let mut test = false;
        let mut controller = env::var("CLASH_OVERRIDE_EXTERNAL_CONTROLLER")
            .ok()
            .filter(|s| !s.is_empty());
        let mut secret = env::var("CLASH_OVERRIDE_SECRET")
            .ok()
            .filter(|s| !s.is_empty());
        while let Some(arg) = args.next() {
            let (key, value) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
            let mut value = || {
                value
                    .map(str::to_owned)
                    .or_else(|| args.next())
                    .ok_or(invalid("missing argument value"))
            };
            match key {
                "-d" | "--home" => home = value()?.into(),
                "-f" | "--config" => file = Some(PathBuf::from(value()?)),
                "-t" | "--test" => test = true,
                "-ext-ctl" | "--external-controller" => controller = Some(value()?),
                "-secret" | "--secret" => secret = Some(value()?),
                "-v" | "--version" => {
                    println!(
                        "meowx-core {} linux/{} (Rust gateway)",
                        env!("CARGO_PKG_VERSION"),
                        env::consts::ARCH
                    );
                    return Ok(None);
                }
                "-h" | "--help" => {
                    println!("meowx-core [-t] [-d DIR] [-f FILE] [-ext-ctl ADDRESS] [-secret TOKEN]\nDefault FILE is DIR/config.yaml. SIGHUP reloads the same file.");
                    return Ok(None);
                }
                _ => return Err(invalid("unknown argument; see meowx-core --help")),
            }
        }
        let home = home.canonicalize()?;
        if !home.is_dir() {
            return Err(invalid("configuration directory missing"));
        }
        let path = file.unwrap_or_else(|| home.join("config.yaml"));
        // Preserve symlinks for atomic subscription updates by the gateway's scripts.
        let path = env::current_dir()?.join(path);
        Ok(Some(Self {
            home,
            path,
            test,
            controller,
            secret,
        }))
    }
    pub fn read(&self) -> io::Result<Value> {
        if fs::metadata(&self.path)?.len() > 4 << 20 {
            return Err(invalid("configuration exceeds 4 MiB"));
        }
        let mut raw = control::yaml(&fs::read(&self.path)?)?;
        if let Some(addr) = &self.controller {
            raw["external-controller"] = json!(addr)
        }
        if let Some(secret) = &self.secret {
            raw["secret"] = json!(secret)
        }
        Ok(raw)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Settings {
    pub tproxy: u16,
    pub mark: u32,
    pub dns: Option<SocketAddr>,
    pub controller: Option<SocketAddr>,
    pub secret: String,
    pub bootstrap: String,
    pub mixed: u16,
    pub explicit: Vec<(SocketAddr, bool)>,
}

fn number(v: &Value) -> io::Result<u32> {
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
fn address(v: &Value) -> io::Result<Option<SocketAddr>> {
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
impl Settings {
    pub fn check(raw: &mut Value) -> io::Result<Self> {
        for key in ["allow-lan", "ipv6", "tcp-concurrent", "unified-delay"] {
            if !raw[key].is_null() && !raw[key].is_boolean() {
                return Err(io::Error::other(format!("{key} must be a boolean")));
            }
        }
        if !raw["dns"]["enable"].is_null() && !raw["dns"]["enable"].is_boolean() {
            return Err(invalid("dns.enable must be a boolean"));
        }
        if raw["dns"]["enhanced-mode"] == "fake-ip" {
            if let Some(net) = raw["dns"].get("fake-ip-range") {
                if net
                    .as_str()
                    .and_then(|s| s.parse::<ipnet::Ipv4Net>().ok())
                    .is_none()
                {
                    return Err(invalid("invalid fake-ip-range"));
                }
            }
        }
        for key in [
            "tproxy-port",
            "mixed-port",
            "port",
            "socks-port",
            "redir-port",
        ] {
            let port = u16::try_from(number(&raw[key])?).map_err(|_| invalid("invalid port"))?;
            if port != 0 && key == "redir-port" {
                return Err(io::Error::other(format!(
                    "unsupported separate {key}; use mixed-port or tproxy-port"
                )));
            }
            if raw.get(key).is_some() {
                raw[key] = json!(port)
            }
        }
        let tproxy = number(&raw["tproxy-port"])? as u16;
        let mixed = number(&raw["mixed-port"])? as u16;
        let mut explicit = Vec::new();
        for (key, socks) in [("port", false), ("socks-port", true)] {
            let p = number(&raw[key])? as u16;
            if p == 0 {
                continue;
            }
            let ip = if raw["allow-lan"] != true {
                "127.0.0.1"
            } else {
                match raw["bind-address"].as_str().unwrap_or("*") {
                    "*" | "" if raw["ipv6"] == true => "::",
                    "*" | "" => "0.0.0.0",
                    text => text.trim_matches(['[', ']']),
                }
            };
            explicit.push((
                SocketAddr::new(ip.parse().map_err(|_| invalid("invalid bind-address"))?, p),
                socks,
            ));
        }
        let mark = if tproxy != 0 && raw["routing-mark"].is_null() {
            666
        } else {
            number(&raw["routing-mark"])?
        };
        if tproxy != 0 && mark == 0 {
            return Err(invalid("tproxy-port requires a nonzero routing-mark"));
        }
        raw["routing-mark"] = json!(mark);
        if raw["tun"]["enable"] == true {
            return Err(invalid("gateway expects nftables, disable tun.enable"));
        }
        if !raw["dns"].is_null() && !raw["dns"].is_object() {
            return Err(invalid("dns must be a mapping"));
        }
        let dns = if raw["dns"]["enable"] == false {
            None
        } else {
            address(&raw["dns"]["listen"])?
        };
        let controller = address(&raw["external-controller"])?;
        let mut secret = match &raw["secret"] {
            Value::Null => String::new(),
            Value::String(s) => s.clone(),
            _ => return Err(invalid("secret must be a quoted string")),
        };
        if controller.is_some_and(|a| !a.ip().is_loopback()) && secret.trim().is_empty() {
            secret.clear();
            eprintln!("external-controller has no secret; only local API access is allowed");
        }
        if explicit.is_empty() && tproxy == 0 && mixed == 0 && dns.is_none() && controller.is_none()
        {
            return Err(invalid("no gateway listeners enabled"));
        }
        let mut ports = std::collections::HashSet::new();
        for port in [
            tproxy,
            mixed,
            dns.map_or(0, |a| a.port()),
            controller.map_or(0, |a| a.port()),
        ]
        .into_iter()
        .chain(explicit.iter().map(|(a, _)| a.port()))
        {
            if port != 0 && !ports.insert(port) {
                return Err(invalid("conflicting gateway listener ports"));
            }
        }
        if !raw["mode"].is_null()
            && !matches!(raw["mode"].as_str(), Some("direct" | "rule" | "global"))
        {
            return Err(invalid("mode must be direct, rule or global"));
        }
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
        Ok(Self {
            tproxy,
            mark,
            dns,
            controller,
            secret,
            explicit,
            bootstrap: upstream.join(","),
            mixed,
        })
    }
}
