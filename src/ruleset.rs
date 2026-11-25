use crate::config::invalid;
use ipnet::IpNet;
use regex::{Regex, RegexBuilder, RegexSet};
use serde_json::Value;
use std::{
    collections::HashSet,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

pub const LIMIT: usize = 64 << 20;

#[derive(Clone, Copy)]
pub struct Flow<'a> {
    pub original_ip: bool,
    pub host: &'a str,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub udp: bool,
    pub http: Option<(&'a str, &'a str)>,
}

pub enum Test {
    Provider(Arc<crate::providers::Provider>),
    NoResolve(Box<Test>),
    Always,
    Never,
    Exact(String),
    Suffix(String),
    Contains(String),
    Regex(Regex),
    Net(IpNet, bool),
    Ports(Vec<(u16, u16)>, bool),
    Udp(bool),
    Private,
    Asn(u32),
    UserAgent(Regex),
    Url(Regex),
    Geo(String, Arc<maxminddb::Reader<Vec<u8>>>),
    Site(Arc<crate::geodata::Sites>),
    All(Vec<Test>),
    Any(Vec<Test>),
    Not(Box<Test>),
}

fn glob(pattern: &str) -> String {
    format!(
        "^{}$",
        regex::escape(pattern)
            .replace(r"\*", ".*")
            .replace(r"\?", ".")
    )
}
fn expression(s: &str) -> io::Result<Regex> {
    RegexBuilder::new(s)
        .case_insensitive(true)
        .size_limit(2 << 20)
        .build()
        .map_err(|_| invalid("invalid rule regular expression"))
}
pub fn fields(line: &str) -> io::Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0i16;
    let mut quoted = false;
    for (i, b) in line.bytes().enumerate() {
        match b {
            b'"' => quoted = !quoted,
            b'(' if !quoted => {
                depth += 1;
                if depth > 64 {
                    return Err(invalid("rule nesting too deep"));
                }
            }
            b')' if !quoted => {
                depth -= 1;
                if depth < 0 {
                    return Err(invalid("unmatched rule parenthesis"));
                }
            }
            b',' if !quoted && depth == 0 => {
                parts.push(line[start..i].trim());
                start = i + 1
            }
            _ => {}
        }
    }
    if depth != 0 || quoted {
        return Err(invalid("unterminated rule field"));
    }
    parts.push(line[start..].trim());
    Ok(parts)
}
fn unwrap_term(v: &str) -> io::Result<&str> {
    v.strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(invalid("invalid logical rule"))
}
impl Test {
    pub fn parse(line: &str) -> io::Result<Self> {
        Self::parse_with(line, &Default::default(), 0)
    }
    pub fn parse_with(line: &str, sets: &crate::providers::List, depth: usize) -> io::Result<Self> {
        if depth > 48 {
            return Err(invalid("logical rule nesting too deep"));
        }
        if let Some((pred, flag)) = line.rsplit_once(',') {
            if flag.trim().eq_ignore_ascii_case("no-resolve") {
                return Ok(Self::NoResolve(Box::new(Self::parse_with(
                    pred,
                    sets,
                    depth + 1,
                )?)));
            }
        }
        let (op, value) = line.split_once(',').unwrap_or((line, ""));
        let op = op.trim().to_ascii_uppercase();
        let val = value
            .trim()
            .strip_suffix(",no-resolve")
            .unwrap_or(value.trim())
            .trim()
            .trim_matches('"');
        let lower = val.trim_end_matches('.').to_ascii_lowercase();
        Ok(match op.as_str() {
            "MATCH" | "FINAL" => Self::Always,
            "DOMAIN" => Self::Exact(lower),
            "DOMAIN-SUFFIX" => Self::Suffix(lower),
            "DOMAIN-KEYWORD" => Self::Contains(lower),
            "DOMAIN-WILDCARD" => Self::Regex(expression(&glob(&lower))?),
            "DOMAIN-REGEX" => Self::Regex(expression(val)?),
            "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => Self::Net(
                val.parse().map_err(|_| invalid("invalid rule CIDR"))?,
                op == "SRC-IP-CIDR",
            ),
            "SRC-PORT" | "DST-PORT" => {
                let ports = val
                    .split('/')
                    .map(|s| {
                        let (lo, hi) = s.split_once('-').unwrap_or((s, s));
                        let port =
                            |p: &str| p.trim().parse::<u16>().map_err(|_| invalid("invalid port"));
                        let pair = (port(lo)?, port(hi)?);
                        if pair.0 > pair.1 {
                            return Err(invalid("invalid port range"));
                        }
                        Ok(pair)
                    })
                    .collect::<io::Result<_>>()?;
                Self::Ports(ports, op == "SRC-PORT")
            }
            "NETWORK" if val.eq_ignore_ascii_case("udp") || val.eq_ignore_ascii_case("tcp") => {
                Self::Udp(val.eq_ignore_ascii_case("udp"))
            }
            "GEOIP" if val.eq_ignore_ascii_case("private") => Self::Private,
            "GEOIP" => Self::Geo(val.to_owned(), crate::geodata::ip_db()?),
            "RULE-SET" => sets.get(val).cloned().map_or(Self::Never, Self::Provider),
            "GEOSITE" => Self::Site(crate::geodata::sites(val)?),
            "AND" | "OR" | "NOT" => {
                let children = fields(unwrap_term(val)?)?
                    .into_iter()
                    .map(|c| Self::parse_with(unwrap_term(c)?, sets, depth + 1))
                    .collect::<io::Result<Vec<_>>>()?;
                match op.as_str() {
                    "AND" => Self::All(children),
                    "OR" => Self::Any(children),
                    _ if children.len() == 1 => {
                        Self::Not(Box::new(children.into_iter().next().unwrap()))
                    }
                    _ => return Err(invalid("NOT requires one operand")),
                }
            }
            "IP-ASN" => Self::Asn(
                val.trim_start_matches("AS")
                    .trim_start_matches("as")
                    .parse()
                    .map_err(|_| invalid("invalid IP ASN"))?,
            ),
            "USER-AGENT" => Self::UserAgent(expression(&glob(val))?),
            "URL-REGEX" => Self::Url(expression(val)?),
            "PROCESS-NAME" | "PROCESS-PATH" | "DSCP" => Self::Never,
            _ => return Err(invalid("unsupported routing rule")),
        })
    }
    pub fn needs_ip(&self) -> bool {
        match self {
            Self::Asn(_) | Self::Net(_, false) | Self::Private | Self::Geo(..) => true,
            Self::Provider(p) => p.needs_ip(),
            Self::Any(v) | Self::All(v) => v.iter().any(Test::needs_ip),
            Self::Not(t) => t.needs_ip(),
            _ => false,
        }
    }
    pub fn matches(&self, f: &Flow) -> bool {
        match self {
            Self::NoResolve(t) => (f.original_ip || !t.needs_ip()) && t.matches(f),
            Self::Provider(p) => p.matches(f),
            Self::Asn(n) => crate::geodata::asn(f.dst.ip()) == Some(*n),
            Self::UserAgent(r) => f
                .http
                .is_some_and(|(ua, _)| !ua.is_empty() && r.is_match(ua)),
            Self::Url(r) => f
                .http
                .is_some_and(|(_, url)| !url.is_empty() && r.is_match(url)),
            Self::Always => true,
            Self::Never => false,
            Self::Exact(v) => !f.host.is_empty() && f.host == v,
            Self::Suffix(v) => {
                !f.host.is_empty()
                    && (f.host == v
                        || f.host
                            .strip_suffix(v.as_str())
                            .is_some_and(|p| p.ends_with('.')))
            }
            Self::Contains(v) => !f.host.is_empty() && f.host.contains(v),
            Self::Regex(r) => !f.host.is_empty() && r.is_match(f.host),
            Self::Net(net, src) => {
                net.contains(&if *src { f.src.ip() } else { f.dst.ip() })
            }
            Self::Ports(r, src) => {
                let p = if *src { f.src.port() } else { f.dst.port() };
                r.iter().any(|&(a, b)| a <= p && p <= b)
            }
            Self::Udp(udp) => *udp == f.udp,
            Self::Private => {
                match f.dst.ip() { IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(), IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local() }
            }
            Self::Geo(code, db) => crate::geodata::country(db, f.dst.ip(), Some(code))
                .eq_ignore_ascii_case(code),
            Self::Site(s) => s.matches(f.host),
            Self::All(v) => v.iter().all(|t| t.matches(f)),
            Self::Any(v) => v.iter().any(|t| t.matches(f)),
            Self::Not(t) => !t.matches(f),
        }
    }
}

pub struct Domains {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    wild: RegexSet,
}
impl Domains {
    fn new(lines: &[String]) -> io::Result<Self> {
        let mut exact = HashSet::new();
        let mut suffix = HashSet::new();
        let mut wild = Vec::new();
        for s in lines {
            let pattern = s.trim().to_ascii_lowercase();
            if pattern.contains(|c: char| c.is_whitespace() || "<>\"'".contains(c)) {
                return Err(invalid("invalid domain pattern"));
            }
            let all = pattern.starts_with("+.");
            let sub = pattern.starts_with('.');
            let name = pattern
                .trim_start_matches("+.")
                .split('.')
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join(".");
            if name.is_empty() {
                continue;
            }
            if name.contains('*') {
                let pattern = name
                    .split('.')
                    .map(|s| {
                        if s == "*" {
                            "[^.]+".into()
                        } else {
                            regex::escape(s)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(r"\.");
                let prefix = if all {
                    r"(?:[^.]+\.)*"
                } else if sub {
                    r"(?:[^.]+\.)+"
                } else {
                    ""
                };
                wild.push(format!("^{prefix}{pattern}$"));
            } else {
                if !sub {
                    exact.insert(name.clone());
                }
                if all || sub {
                    suffix.insert(name);
                }
            }
        }
        let wild = regex::RegexSetBuilder::new(wild)
            .size_limit(16 << 20)
            .build()
            .map_err(|_| invalid("invalid wildcard domain set"))?;
        Ok(Self {
            exact,
            suffix,
            wild,
        })
    }
    fn matches(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        if self.exact.contains(host) || self.wild.is_match(host) {
            return true;
        }
        let mut s = host;
        while let Some((_, rest)) = s.split_once('.') {
            if self.suffix.contains(rest) {
                return true;
            }
            s = rest
        }
        false
    }
}

pub enum Set {
    Domains(Domains),
    BinaryDomains(crate::mrs::Domains),
    Ranges(Vec<(u128, u128)>),
    Classical(Vec<Test>),
}
pub fn merge(mut rs: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    rs.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::new();
    for (a, b) in rs {
        if let Some(last) = out.last_mut() {
            if a <= last.1.saturating_add(1) {
                last.1 = last.1.max(b);
                continue;
            }
        }
        out.push((a, b))
    }
    out
}
impl Set {
    pub fn needs_ip(&self) -> bool {
        match self {
            Self::Ranges(_) => true,
            Self::Classical(v) => v.iter().any(Test::needs_ip),
            _ => false,
        }
    }
    pub fn matches(&self, f: &Flow) -> bool {
        match self {
            Self::Domains(d) => d.matches(f.host),
            Self::BinaryDomains(d) => d.matches(f.host),
            Self::Classical(v) => v.iter().any(|p| p.matches(f)),
            Self::Ranges(rs) => {
                let n = u128::from(match f.dst.ip() { IpAddr::V4(ip) => ip.to_ipv6_mapped(), IpAddr::V6(ip) => ip });
                let i = rs.partition_point(|r| r.0 <= n);
                i > 0 && n <= rs[i - 1].1
            }
        }
    }
    pub fn decode(cfg: &Value, data: Option<&[u8]>) -> io::Result<(Self, usize)> {
        let behavior = cfg["behavior"].as_str().unwrap_or("domain");
        let format = cfg["format"].as_str().unwrap_or("yaml");
        let lines: Vec<String> = if let Some(bytes) = data {
            if format == "mrs" {
                return crate::mrs::decode(bytes, behavior);
            }
            let body = std::str::from_utf8(bytes)
                .map_err(|_| invalid("rule set is not UTF-8"))?
                .trim_start_matches('\u{feff}');
            if body.trim_start().starts_with('<') {
                return Err(invalid("received HTML instead of rules"));
            }
            match format {
                "text" => body
                    .lines()
                    .map(|s| {
                        s.split('#')
                            .next()
                            .unwrap_or("")
                            .split("//")
                            .next()
                            .unwrap_or("")
                            .trim()
                    })
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect(),
                "yaml" => {
                    let v: Value = serde_yaml_ng::from_str(body)
                        .map_err(|_| invalid("invalid provider YAML"))?;
                    let p = v.get("payload").ok_or(invalid("missing rule payload"))?;
                    if p.is_null() {
                        vec![]
                    } else {
                        serde_json::from_value(p.clone())
                            .map_err(|_| invalid("invalid rule payload"))?
                    }
                }
                _ => return Err(invalid("unknown rule provider format")),
            }
        } else {
            serde_json::from_value(cfg["payload"].clone())
                .map_err(|_| invalid("missing inline rule payload"))?
        };
        let count = lines.len();
        let set = match behavior {
            "domain" => Self::Domains(Domains::new(&lines)?),
            "ipcidr" => {
                let mut rs = Vec::new();
                for s in lines {
                    let n = s
                        .parse::<IpNet>()
                        .map_err(|_| invalid("invalid provider CIDR"))?;
                    rs.push(match n {
                        IpNet::V4(v) => (
                            u128::from(v.network().to_ipv6_mapped()),
                            u128::from(v.broadcast().to_ipv6_mapped()),
                        ),
                        IpNet::V6(v) => (u128::from(v.network()), u128::from(v.broadcast())),
                    });
                }
                Self::Ranges(merge(rs))
            }
            "classical" => Self::Classical(
                lines
                    .iter()
                    .map(|s| Test::parse(s))
                    .collect::<io::Result<_>>()?,
            ),
            _ => return Err(invalid("unknown rule provider behavior")),
        };
        Ok((set, count))
    }
}
pub fn bounded(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(LIMIT as u64 + 1).read_to_end(&mut out)?;
    if out.len() > LIMIT {
        return Err(invalid("provider exceeds size limit"));
    }
    Ok(out)
}
