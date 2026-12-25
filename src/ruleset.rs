use crate::config::invalid;
use ipnet::IpNet;
use regex::{Regex, RegexBuilder, RegexSet};
use serde_json::Value;
use std::{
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
    Owner(Regex, bool),
    Uid(Vec<(u32, u32)>),
    Dscp(u8),
    Inbound(String, String),
    InPort(u16),
    SrcAsn(u32),
    SrcGeo(String, Arc<maxminddb::Reader<Vec<u8>>>),
    Exact(String),
    Suffix(String),
    Contains(String),
    Regex(Regex),
    Net(IpNet, bool),
    /// IP-SUFFIX：地址的低 n 位与给定地址相同（第三项为 true 时看源地址）
    IpSuffix(IpAddr, u8, bool),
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

/// 订阅、逻辑子规则以及规则集中的显式域名规则共用这套通配符语义。
enum DomainRule<'a> {
    Exact(&'a str),
    Suffix(&'a str),
    Wildcard(&'a str),
}

fn valid_domain(value: &str) -> bool {
    !value.trim_start_matches("+.").trim_matches('.').is_empty()
        && !value.contains(|c: char| c.is_whitespace() || c.is_control() || "<>\"',/".contains(c))
}

impl<'a> DomainRule<'a> {
    fn parse(kind: &str, value: &'a str) -> io::Result<Self> {
        let suffix = kind.eq_ignore_ascii_case("DOMAIN-SUFFIX");
        if !suffix && !kind.eq_ignore_ascii_case("DOMAIN") {
            return Err(invalid("unsupported domain provider entry"));
        }
        let value = value.trim();
        let value = if suffix {
            value.strip_prefix("*.")
                .filter(|name| !name.contains(['*', '?']))
                .unwrap_or(value)
        } else {
            value
        };
        if !valid_domain(value) {
            return Err(invalid("invalid domain pattern"));
        }
        if value.contains(['*', '?']) {
            Ok(Self::Wildcard(value))
        } else if suffix {
            Ok(Self::Suffix(value))
        } else {
            Ok(Self::Exact(value))
        }
    }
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
        let lower = |s: &str| s.trim_end_matches('.').to_ascii_lowercase();
        Ok(match op.as_str() {
            "MATCH" | "FINAL" => Self::Always,
            "DOMAIN" | "DOMAIN-SUFFIX" => match DomainRule::parse(&op, val)? {
                DomainRule::Exact(s) => Self::Exact(lower(s)),
                DomainRule::Suffix(s) => Self::Suffix(lower(s)),
                DomainRule::Wildcard(s) => Self::Regex(expression(&glob(&lower(s)))?),
            },
            "DOMAIN-KEYWORD" => Self::Contains(lower(val)),
            "DOMAIN-WILDCARD" => Self::Regex(expression(&glob(&lower(val)))?),
            "DOMAIN-REGEX" => Self::Regex(expression(val)?),
            "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => Self::Net(
                val.parse().map_err(|_| invalid("invalid rule CIDR"))?,
                op == "SRC-IP-CIDR",
            ),
            "IP-SUFFIX" | "SRC-IP-SUFFIX" => {
                let (ip, bits) = val.split_once('/').ok_or(invalid("invalid rule IP suffix"))?;
                let ip: IpAddr = ip.trim().parse().map_err(|_| invalid("invalid rule IP suffix"))?;
                let bits: u8 = bits.trim().parse().map_err(|_| invalid("invalid rule IP suffix"))?;
                if bits == 0 || bits > if ip.is_ipv4() { 32 } else { 128 } {
                    return Err(invalid("invalid rule IP suffix"));
                }
                Self::IpSuffix(ip, bits, op == "SRC-IP-SUFFIX")
            }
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
            // PROCESS-NAME / PROCESS-PATH 本来就按通配符匹配，-WILDCARD 是 mihomo 的显式写法
            "PROCESS-NAME" | "PROCESS-PATH" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX"
            | "PROCESS-NAME-WILDCARD" | "PROCESS-PATH-WILDCARD" =>
                Self::Owner(if op.ends_with("REGEX") {expression(val)?} else {expression(&glob(val))?},op.starts_with("PROCESS-PATH")),
            "UID" => Self::Uid(val.split('/').map(|item| {
                let (lo,hi)=item.split_once('-').unwrap_or((item,item));
                let lo=lo.parse().map_err(|_|invalid("invalid UID"))?;
                let hi=hi.parse().map_err(|_|invalid("invalid UID"))?;
                if lo>hi{return Err(invalid("invalid UID range"));} Ok((lo,hi))
            }).collect::<io::Result<_>>()?),
            "DSCP" => Self::Dscp(val.parse().ok().filter(|n|*n<64).ok_or(invalid("invalid DSCP"))?),
            "IN-TYPE" | "IN-NAME" | "IN-USER" => Self::Inbound(op, val.to_owned()),
            "IN-PORT"=>Self::InPort(val.parse().map_err(|_|invalid("invalid inbound port"))?),
            "SRC-IP-ASN"=>Self::SrcAsn(val.trim_start_matches("AS").parse().map_err(|_|invalid("invalid source ASN"))?),
            "SRC-GEOIP"=>Self::SrcGeo(val.to_owned(),crate::geodata::ip_db()?),
            _ => return Err(invalid("unsupported routing rule")),
        })
    }
    pub fn needs_ip(&self) -> bool {
        match self {
            Self::Asn(_) | Self::Net(_, false) | Self::IpSuffix(_, _, false) | Self::Private | Self::Geo(..) => true,
            Self::Provider(p) => p.needs_ip(),
            Self::Any(v) | Self::All(v) => v.iter().any(Test::needs_ip),
            Self::Not(t) => t.needs_ip(),
            _ => false,
        }
    }
    pub fn matches(&self, f: &Flow) -> bool {
        match self {
            // no-resolve 只是不为它去解析（同 mihomo）：规则集照样匹配域名条目，IP 条目在目标地址未知（未指定地址）时不命中；
            // 已经知道目标 IP（本来就是 IP，或前面的规则触发过解析，见 Config::match_rules）时照样拿来比。
            // 以前混着 IP 条目的规则集整条不命中：blackmatrix7 的 China 写成 `RULE-SET,China,DIRECT,no-resolve` 时国内网站全走代理
            Self::NoResolve(t) => match t.as_ref() {
                Self::Provider(_) => t.matches(f),
                _ => (f.original_ip || !t.needs_ip() || !f.dst.ip().is_unspecified()) && t.matches(f),
            },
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
            Self::Owner(pattern,path)=>crate::flow_context::INBOUND.try_with(|ctx| {
                let owner=ctx.owner(); let value=if *path {&owner.path} else {&owner.name};
                !value.is_empty() && pattern.is_match(value)
            }).unwrap_or(false),
            Self::Uid(ranges)=>crate::flow_context::INBOUND.try_with(|ctx|ctx.owner().uid.is_some_and(|id|ranges.iter().any(|(lo,hi)|*lo<=id&&id<=*hi))).unwrap_or(false),
            Self::Dscp(value)=>crate::flow_context::INBOUND.try_with(|ctx|crate::flow_context::dscp(ctx.key)==Some(*value)).unwrap_or(false),
            Self::InPort(port)=>crate::flow_context::INBOUND.try_with(|ctx|ctx.port==*port && *port!=0).unwrap_or(false),
            Self::Inbound(field,value)=>crate::flow_context::INBOUND.try_with(|ctx|match field.as_str() {
                "IN-TYPE"=>ctx.inbound.eq_ignore_ascii_case(value),
                "IN-NAME"=>ctx.name().eq_ignore_ascii_case(value),
                _=>!ctx.user.is_empty() && ctx.user==*value,
            }).unwrap_or(false),
            Self::SrcAsn(n)=>crate::geodata::asn(f.src.ip())==Some(*n),
            Self::SrcGeo(code,db)=>crate::geodata::country(db,f.src.ip(),Some(code)).eq_ignore_ascii_case(code),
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
            // 目标是未指定地址 = 还不知道目标 IP（域名来的流量还没解析）：目标 IP 类条件不命中
            Self::Net(net, src) => {
                (*src || !f.dst.ip().is_unspecified()) && net.contains(&if *src { f.src.ip() } else { f.dst.ip() })
            }
            Self::IpSuffix(_, _, false) if f.dst.ip().is_unspecified() => false,
            Self::IpSuffix(want, bits, src) => {
                match (*want, if *src { f.src.ip() } else { f.dst.ip() }) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)) << (32 - u32::from(*bits)) == 0,
                    (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)) << (128 - u32::from(*bits)) == 0,
                    _ => false,
                }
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

/// 文本 / YAML 规则集的域名列表：建成与 .mrs 同一种紧凑字典树（`mrs::Domains`），带 `*` 的写法另走正则。
/// 以前是两个 `HashSet<String>`（`+.` 的条目两边各一份），每条一次堆分配：20 万条的列表常驻 20MB、
/// 构建峰值 58MB；现在约 3.7MB
pub struct Domains {
    set: crate::mrs::Domains,
    wild: RegexSet,
}
impl Domains {
    fn new(name: &str, lines: &[&str]) -> io::Result<(Self, usize)> {
        let bytes = lines.iter().map(|s| s.len()).sum();
        let mut builder = crate::mrs::Builder::with_capacity(bytes, lines.len());
        let mut wild = Vec::new();
        let count = parse_entries(name, lines, |pattern| {
            if let Some((kind, value)) = pattern.split_once(',') {
                match DomainRule::parse(kind.trim(), value)? {
                    DomainRule::Exact(s) => builder.insert_domain(s, false),
                    DomainRule::Suffix(s) => builder.insert_domain(s, true),
                    DomainRule::Wildcard(s) => {
                        wild.push(glob(&s.trim_end_matches('.').to_ascii_lowercase()));
                    }
                }
            } else if !valid_domain(pattern) {
                return Err(invalid("invalid domain pattern"));
            } else if pattern.contains('*') {
                // 裸域名模式的 * 只匹配一个标签，和 classical 的 DOMAIN-WILDCARD 语义不同。
                let name = pattern.trim_start_matches("+.").to_ascii_lowercase();
                let body = name
                    .split('.')
                    .filter(|s| !s.is_empty())
                    .map(|s| if s == "*" { "[^.]+".into() } else { regex::escape(s) })
                    .collect::<Vec<_>>()
                    .join(r"\.");
                let prefix = if pattern.starts_with("+.") {
                    r"(?:[^.]+\.)*"
                } else if pattern.starts_with('.') {
                    r"(?:[^.]+\.)+"
                } else {
                    ""
                };
                wild.push(format!("^{prefix}{body}$"));
            } else {
                builder.insert(pattern);
            }
            Ok(())
        })?;
        let set = builder.build()?;
        let wild = regex::RegexSetBuilder::new(wild)
            .size_limit(16 << 20)
            .build()
            .map_err(|_| invalid("invalid wildcard domain set"))?;
        Ok((Self { set, wild }, count))
    }
    fn matches(&self, host: &str) -> bool {
        !host.is_empty() && (self.set.matches(host) || self.wild.is_match(host))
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
            Self::Ranges(_) if f.dst.ip().is_unspecified() => false,
            Self::Ranges(rs) => {
                let n = u128::from(match f.dst.ip() { IpAddr::V4(ip) => ip.to_ipv6_mapped(), IpAddr::V6(ip) => ip });
                let i = rs.partition_point(|r| r.0 <= n);
                i > 0 && n <= rs[i - 1].1
            }
        }
    }
    pub fn decode(name: &str, cfg: &Value, data: Option<&[u8]>) -> io::Result<(Self, usize)> {
        let behavior = cfg["behavior"].as_str().unwrap_or("domain");
        let format = cfg["format"].as_str().unwrap_or("yaml");
        let document;
        let lines: Vec<&str> = if let Some(bytes) = data {
            if format == "mrs" {
                return crate::mrs::decode(bytes, behavior);
            }
            let body = std::str::from_utf8(bytes)
                .map_err(|_| invalid("rule set is not UTF-8"))?
                .trim_start_matches('\u{feff}');
            // 明确是网页时整份拒绝；列表开头单独一条写坏的条目仍交给逐条解析。
            if let Some(markup) = body.trim_start().strip_prefix('<') {
                let tag = markup.split(|c: char| c == '>' || c.is_whitespace()).next().unwrap_or("");
                if ["!doctype", "html", "head", "body"].iter().any(|name| tag.eq_ignore_ascii_case(name)) {
                    return Err(invalid("received HTML instead of rules"));
                }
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
                    .collect(),
                "yaml" => match payload_list(body) {
                    Some(lines) => lines,
                    None => {
                        document = crate::yaml::parse(body.as_bytes())
                            .map_err(|_| invalid("invalid provider YAML"))?;
                        let payload = document.get("payload").ok_or(invalid("missing rule payload"))?;
                        if payload.is_null() {
                            Vec::new()
                        } else {
                            // 直接借用 YAML 字符串，避免大型规则集再建一份 JSON 树。
                            let entries = payload.as_sequence().ok_or(invalid("invalid rule payload"))?;
                            entries.iter().map(|v| v.as_str().unwrap_or_default()).collect()
                        }
                    }
                },
                _ => return Err(invalid("unknown rule provider format")),
            }
        } else {
            payload_entries(&cfg["payload"])?
        };
        match behavior {
            "domain" => {
                let (domains, count) = Domains::new(name, &lines)?;
                Ok((Self::Domains(domains), count))
            }
            "ipcidr" => {
                let mut ranges = Vec::new();
                let count = parse_entries(name, &lines, |line| {
                    let cidr = if let Some((op, args)) = line.split_once(',') {
                        let op = op.trim();
                        if !op.eq_ignore_ascii_case("IP-CIDR") && !op.eq_ignore_ascii_case("IP-CIDR6") {
                            return Err(invalid("unsupported CIDR provider entry"));
                        }
                        args.split(',').next().unwrap_or_default().trim()
                    } else {
                        line
                    };
                    let net = cidr.parse::<IpNet>().map_err(|_| invalid("invalid provider CIDR"))?;
                    ranges.push(match net {
                        IpNet::V4(v) => (
                            u128::from(v.network().to_ipv6_mapped()),
                            u128::from(v.broadcast().to_ipv6_mapped()),
                        ),
                        IpNet::V6(v) => (u128::from(v.network()), u128::from(v.broadcast())),
                    });
                    Ok(())
                })?;
                Ok((Self::Ranges(merge(ranges)), count))
            }
            "classical" => {
                let mut rules = Vec::new();
                let count = parse_entries(name, &lines, |line| {
                    rules.push(Test::parse(line)?);
                    Ok(())
                })?;
                Ok((Self::Classical(rules), count))
            }
            _ => Err(invalid("unknown rule provider behavior")),
        }
    }
}

fn payload_entries(payload: &Value) -> io::Result<Vec<&str>> {
    let entries = payload.as_array().ok_or(invalid("invalid rule payload"))?;
    // 非字符串条目同空条目一起计入本次警告；保留原位置。
    Ok(entries.iter().map(|v| v.as_str().unwrap_or_default()).collect())
}

fn parse_entries(
    name: &str,
    lines: &[&str],
    mut insert: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<usize> {
    let mut skipped = 0;
    let mut first_error = None;
    for (index, line) in lines.iter().enumerate() {
        if let Err(error) = insert(line.trim()) {
            skipped += 1;
            first_error.get_or_insert((index + 1, error));
        }
    }
    // 空列表可以显式清空规则；有条目却全都无法识别时，保留上一份可用缓存。
    let accepted = lines.len() - skipped;
    if let Some((index, error)) = first_error {
        let detail = format!("规则集 {name} 跳过 {skipped} 条，保留 {accepted} 条；第 {index} 条：{error}");
        if accepted == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, detail));
        }
        crate::observe::log("warning", &detail);
    }
    Ok(accepted)
}
/// 规则集 YAML 最常见的写法（顶层只有 `payload:`，下面一行一个 `- 条目`，条目可带单 / 双引号）直接逐行切出来，
/// 不经 serde 建整棵值树（20 万条的列表那样解析一遍峰值 50MB+）。有别的写法（转义、流式列表、多行、
/// 别的顶层键……）就返回 None，交给完整的 YAML 解析
fn payload_list(body: &str) -> Option<Vec<&str>> {
    let mut lines = body.lines();
    loop {
        let line = lines.next()?;
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if line.trim_end() != "payload:" {
            return None;
        }
        break;
    }
    // 先按行数预留：20 万条一路倍增的话，旧缓冲都留在进程里（安卓上 malloc 用过的不还给系统）
    let mut out = Vec::with_capacity(body.bytes().filter(|&b| b == b'\n').count() + 1);
    for line in lines {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if !line.starts_with([' ', '-']) {
            return None;
        }
        let item = t.strip_prefix("- ")?.trim();
        let item = match item.as_bytes().first() {
            Some(b'\'') => {
                let inner = item.strip_prefix('\'')?.strip_suffix('\'')?;
                if inner.contains('\'') {
                    return None;
                }
                inner
            }
            Some(b'"') => {
                let inner = item.strip_prefix('"')?.strip_suffix('"')?;
                if inner.contains(['"', '\\']) {
                    return None;
                }
                inner
            }
            _ => {
                if item.contains(" #") || item.starts_with(['[', '{', '&', '*', '!', '|', '>', '%', '@', '`']) {
                    return None;
                }
                item
            }
        };
        out.push(item);
    }
    Some(out)
}
pub fn bounded(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(LIMIT as u64 + 1).read_to_end(&mut out)?;
    if out.len() > LIMIT {
        return Err(invalid("provider exceeds size limit"));
    }
    Ok(out)
}

#[cfg(test)]
mod domain_tests {
    use super::{payload_list, Domains};
    use crate::config::invalid;
    use regex::RegexSet;
    use std::{collections::HashSet, io};

    // 旧实现（两个 HashSet）原样留作参照
    struct OldDomains {
        exact: HashSet<String>,
        suffix: HashSet<String>,
        wild: RegexSet,
    }
    impl OldDomains {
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


    fn queries(entries: &[&str], seed: &mut u64) -> Vec<String> {
        let mut rnd = || {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed
        };
        let mut out = Vec::new();
        for e in entries.iter().take(20000) {
            let name = e.trim_start_matches("+.").trim_start_matches('.').to_ascii_lowercase();
            out.push(name.clone());
            out.push(format!("x{}.{name}", rnd() % 100));
            out.push(format!("a.b.{name}"));
            if let Some((_, parent)) = name.split_once('.') {
                out.push(parent.to_owned());
            }
            out.push(format!("{name}x"));
        }
        for _ in 0..2000 {
            out.push(format!("r{}.example{}.com", rnd() % 1000, rnd() % 50));
        }
        out
    }

    fn compare(entries: &[&str], label: &str) {
        let owned: Vec<String> = entries.iter().map(|s| s.to_string()).collect();
        let old = OldDomains::new(&owned).unwrap();
        let (new, _) = Domains::new(label, entries).unwrap();
        let mut seed = 0x9E3779B97F4A7C15;
        let qs = queries(entries, &mut seed);
        let mut hits = 0;
        for q in &qs {
            let (a, b) = (old.matches(q), new.matches(q));
            assert_eq!(a, b, "{label}: 查询 {q} 旧 {a} 新 {b}");
            hits += a as usize;
        }
        println!("{label}: {} 次查询一致（命中 {hits}）", qs.len());
    }

    #[test]
    fn same_answers_as_hashset() {
        let entries = [
            "+.Example.COM", "example.org", ".sub.example.net", "a..b.com", "+.*.wild.com", "*.star.io",
            ".*.deep.io", "+.dup.com", "dup.com", ".dup.com", "", "+.", "x.y.z",
        ];
        compare(&entries, "边界用例");
    }

    #[test]
    fn payload_fast_path() {
        assert_eq!(
            payload_list("# c\npayload:\n  - '+.a.com'\n  - \"b.com\"\n  # x\n  - c.com\n\n").unwrap(),
            vec!["+.a.com", "b.com", "c.com"]
        );
        assert!(payload_list("payload:\n  - 'it''s'\n").is_none());
        assert!(payload_list("payload:\n  - \"a\\u0041\"\n").is_none());
        assert!(payload_list("payload: ['a.com']\n").is_none());
        assert!(payload_list("name: x\npayload:\n  - a.com\n").is_none());
        assert!(payload_list("payload:\n  - a.com\nother: 1\n").is_none());
        assert!(payload_list("payload:\n  - a.com # note\n").is_none());
    }

    /// `RULESET_CORPUS=<目录>`：真实列表上快速路径与 serde 逐条相同、新旧实现查询结果相同
    #[test]
    fn corpus_equivalence() {
        let Ok(dir) = std::env::var("RULESET_CORPUS") else { return };
        let mut paths: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let body = std::fs::read_to_string(&path).unwrap();
            let name = path.file_stem().unwrap().to_string_lossy().to_string();
            let fast = payload_list(&body).expect("快速路径应认得");
            let v: serde_json::Value = serde_yaml_ng::from_str(&body).unwrap();
            let slow: Vec<String> = serde_json::from_value(v["payload"].clone()).unwrap();
            assert_eq!(fast, slow, "{name}: 快速路径与 serde 不一致");
            if !name.contains("cidr") && name != "applications" {
                compare(&fast, &name);
            }
        }
    }
}

#[cfg(test)]
mod memory_tests {
    /// `RULESET_CORPUS=<目录>`：逐份解析目录里的规则集，报常驻与构建峰值（全局计数分配器的读数）
    #[test]
    fn corpus_memory() {
        let Ok(dir) = std::env::var("RULESET_CORPUS") else { return };
        let mut keep = Vec::new();
        let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.path()).collect();
        names.sort();
        for path in names {
            let bytes = std::fs::read(&path).unwrap();
            let name = path.file_stem().unwrap().to_string_lossy().to_string();
            let behavior = if name.contains("cidr") { "ipcidr" } else if name == "applications" { "classical" } else { "domain" };
            let cfg = serde_json::json!({"behavior": behavior});
            let before = crate::heap::in_use();
            crate::heap::reset_peak();
            let (set, count) = super::Set::decode(&name, &cfg, Some(&bytes)).unwrap();
            let after = crate::heap::in_use();
            println!("{name:14} {count:7} 条  原文 {:6} KB  常驻 {:7} KB  峰值 {:7} KB",
                bytes.len() / 1024, (after - before) / 1024, (crate::heap::peak() - before) / 1024);
            keep.push(set);
        }
    }
}
