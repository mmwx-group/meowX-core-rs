use super::*;
use hickory_proto::{
    op::Message,
    rr::{
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
        RecordType,
    },
};
use serde::Deserialize;

#[derive(Deserialize, Copy, Clone, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Action {
    Nodata,
    Refused,
    Address,
    FakeIp,
    Forward,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(rename = "match")]
    pattern: String,
    types: Option<Vec<String>>,
    action: Action,
    address: Option<IpAddr>,
    ttl: Option<u32>,
}
pub(super) struct Rule {
    patterns: Vec<String>,
    types: Vec<u16>,
    pub action: Action,
    pub ip: Option<IpAddr>,
    pub ttl: u32,
}
fn qtype(name: &str) -> Option<u16> {
    let name = name.trim().to_ascii_uppercase();
    name.strip_prefix("TYPE")
        .and_then(|n| n.parse().ok())
        .or_else(|| name.parse::<RecordType>().ok().map(Into::into))
}
impl Rule {
    pub(super) fn parse(dns: &serde_json::Value) -> io::Result<Vec<Self>> {
        let Some(raw) = dns.get("response-rules") else {
            return Ok(vec![]);
        };
        let list = raw
            .as_array()
            .ok_or(invalid("dns.response-rules 需要列表"))?;
        list.iter()
            .enumerate()
            .map(|(i, v)| {
                Self::one(v)
                    .map_err(|e| io::Error::other(format!("dns.response-rules[{}]：{e}", i + 1)))
            })
            .collect()
    }
    fn one(value: &serde_json::Value) -> io::Result<Self> {
        let r: Raw = serde_json::from_value(value.clone())?;
        let mut patterns = Vec::new();
        let mut prefix = "";
        for part in r.pattern.split(',').map(str::trim) {
            if part.is_empty() {
                return Err(invalid("empty DNS rule matcher"));
            }
            if let Some((kind, tag)) = part.split_once(':') {
                if !matches!(kind, "geosite" | "rule-set") || tag.is_empty() {
                    return Err(invalid("invalid DNS rule matcher"));
                }
                prefix = kind;
                patterns.push(part.to_owned());
            } else if prefix.is_empty() {
                patterns.push(part.to_ascii_lowercase());
            } else {
                patterns.push(format!("{prefix}:{part}"));
            }
        }
        if r.types.as_ref().is_some_and(Vec::is_empty) {
            return Err(invalid("empty DNS query types"));
        }
        let types: Vec<_> = r
            .types
            .unwrap_or_default()
            .iter()
            .map(|s| qtype(s).ok_or(invalid("invalid DNS query type")))
            .collect::<io::Result<_>>()?;
        if r.action == Action::Address {
            let ip = r.address.ok_or(invalid("address action needs an IP"))?;
            if !types.is_empty() && !types.contains(&if ip.is_ipv4() { 1 } else { 28 }) {
                return Err(invalid("address family and query types disagree"));
            }
        } else if r.address.is_some() || r.ttl.is_some() {
            return Err(invalid("only address actions accept address and ttl"));
        }
        if r.action == Action::FakeIp
            && !types.is_empty()
            && !types.iter().any(|t| matches!(t, 1 | 28))
        {
            return Err(invalid("fake-ip requires A or AAAA"));
        }
        Ok(Self {
            patterns,
            types,
            action: r.action,
            ip: r.address,
            ttl: r.ttl.unwrap_or(60),
        })
    }
    pub(super) fn matches(&self, host: &str, kind: u16, sets: &crate::providers::List) -> bool {
        (self.types.is_empty() || self.types.contains(&kind))
            && self
                .patterns
                .iter()
                .any(|p| crate::fake_ip::matches(host, p, sets))
    }
}
pub(super) fn address(
    query: &[u8],
    end: usize,
    kind: u16,
    ip: Option<IpAddr>,
    ttl: u32,
) -> Vec<u8> {
    let mut out = header_reply(query, end, 0);
    let bytes = match (kind, ip) {
        (1, Some(IpAddr::V4(ip))) => ip.octets().to_vec(),
        (28, Some(IpAddr::V6(ip))) => ip.octets().to_vec(),
        _ => return out,
    };
    out[7] = 1;
    out.extend([192, 12]);
    out.extend(kind.to_be_bytes());
    out.extend([0, 1]);
    out.extend(ttl.to_be_bytes());
    out.extend((bytes.len() as u16).to_be_bytes());
    out.extend(bytes);
    out
}
#[derive(Default)]
pub(super) struct Params {
    disabled: Vec<u16>,
    ecs: Option<ipnet::IpNet>,
    replace: bool,
}
impl Params {
    pub(super) fn parse(endpoint: &str) -> io::Result<Self> {
        let mut p = Self::default();
        let Some((_, tail)) = endpoint.split_once('#') else {
            return Ok(p);
        };
        for (key, value) in tail.split('&').filter_map(|p| p.split_once('=')) {
            match key {
                "ecs" => {
                    p.ecs = Some(
                        value
                            .parse()
                            .or_else(|_| value.parse::<IpAddr>().map(Into::into))
                            .map_err(|_| invalid("invalid DNS ECS prefix"))?,
                    );
                }
                "ecs-override" => p.replace = value.eq_ignore_ascii_case("true"),
                "disable-ipv4" if value == "true" => p.disabled.push(1),
                "disable-ipv6" if value == "true" => p.disabled.push(28),
                _ if value == "true" && key.starts_with("disable-qtype-") => p.disabled.push(
                    key["disable-qtype-".len()..]
                        .parse()
                        .map_err(|_| invalid("invalid disabled DNS query type"))?,
                ),
                _ => {}
            }
        }
        Ok(p)
    }
    pub(super) fn empty(&self, q: &[u8]) -> Option<Vec<u8>> {
        if self.disabled.is_empty() {
            return None;
        }
        let (_, end, kind) = crate::mesh_dns::question(q)?;
        self.disabled
            .contains(&kind)
            .then(|| header_reply(q, end, 0))
    }
    pub(super) fn query(&self, q: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let Some(cidr) = self.ecs else {
            return Ok(None);
        };
        let mut msg = Message::from_vec(q).map_err(io::Error::other)?;
        let opts = msg.edns.get_or_insert_with(Default::default).options_mut();
        if !self.replace && opts.get(EdnsCode::Subnet).is_some() {
            return Ok(None);
        }
        opts.remove(EdnsCode::Subnet);
        opts.insert(EdnsOption::Subnet(ClientSubnet::new(
            cidr.network(),
            cidr.prefix_len(),
            0,
        )));
        Ok(Some(msg.to_vec().map_err(io::Error::other)?))
    }
    pub(super) fn reply(&self, wire: Vec<u8>) -> io::Result<Vec<u8>> {
        if self.disabled.is_empty() {
            return Ok(wire);
        }
        let mut msg = Message::from_vec(&wire).map_err(io::Error::other)?;
        let mut changed = false;
        for records in [&mut msg.answers, &mut msg.authorities, &mut msg.additionals] {
            let len = records.len();
            records.retain(|r| !self.disabled.contains(&u16::from(r.record_type())));
            changed |= len != records.len();
        }
        if !changed {
            return Ok(wire);
        }
        msg.metadata.authentic_data = false;
        msg.to_vec().map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn invalid_action_and_prefix_fail_during_configuration() {
        for rule in [
            json!({"match":"x.test","types":["AAAA"],"action":"address","address":"192.0.2.5"}),
            json!({"match":"x.test","action":"refused","ttl":5}),
            json!({"match":"x.test","types":["TXT"],"action":"fake-ip"}),
        ] {
            assert!(Rule::one(&rule).is_err());
        }
        assert!(Policy::new(
            &json!({"nameserver-policy":{"x.test":"system#ecs=invalid"}}),
            &Default::default()
        )
        .is_err());
    }

    #[test]
    fn ecs_is_preserved_until_explicitly_overridden() {
        let q = build_query("ecs.test", 1).unwrap();
        let first = Params::parse("system#ecs=192.0.2.0/24")
            .unwrap()
            .query(&q)
            .unwrap()
            .unwrap();
        assert!(Params::parse("system#ecs=198.51.100.0/24")
            .unwrap()
            .query(&first)
            .unwrap()
            .is_none());
        let changed = Params::parse("system#ecs=198.51.100.0/24&ecs-override=true")
            .unwrap()
            .query(&first)
            .unwrap()
            .unwrap();
        assert!(changed.windows(3).any(|b| b == [198, 51, 100]));
        assert_eq!(
            Params::parse("system#disable-qtype-65=true")
                .unwrap()
                .empty(&build_query("https.test", 65).unwrap())
                .unwrap()[3]
                & 15,
            0
        );
    }
}
