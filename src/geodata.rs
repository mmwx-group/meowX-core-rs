use crate::config::invalid;
use prost::Message;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};

#[derive(Clone, PartialEq, Message)]
struct File {
    #[prost(message, repeated, tag = "1")]
    groups: Vec<Group>,
}
#[derive(Clone, PartialEq, Message)]
struct Group {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, repeated, tag = "2")]
    domains: Vec<Domain>,
}
#[derive(Clone, PartialEq, Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    name: String,
    #[prost(message, repeated, tag = "3")]
    attrs: Vec<Attr>,
}
#[derive(Clone, PartialEq, Message)]
struct Attr {
    #[prost(string, tag = "1")]
    key: String,
}

pub struct Sites {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    keyword: Vec<String>,
    regex: regex::RegexSet,
}
impl Sites {
    pub fn matches(&self, name: &str) -> bool {
        if name.is_empty() {
            return false;
        }
        let lower = name.trim_end_matches('.').to_ascii_lowercase();
        if self.exact.contains(&lower)
            || self.keyword.iter().any(|k| lower.contains(k))
            || self.regex.is_match(&lower)
        {
            return true;
        }
        let mut part = lower.as_str();
        loop {
            if self.suffix.contains(part) {
                return true;
            }
            match part.split_once('.') {
                Some((_, s)) => part = s,
                None => return false,
            }
        }
    }
}
#[derive(Default)]
struct Catalog {
    home: PathBuf,
    asn: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    ip: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    groups: Option<HashMap<String, Group>>,
    compiled: HashMap<String, Arc<Sites>>,
}
static DB: LazyLock<Mutex<Catalog>> = LazyLock::new(Default::default);
pub fn home() -> PathBuf {
    DB.lock().unwrap().home.clone()
}
pub fn set_home(path: &Path) {
    let mut c = DB.lock().unwrap();
    if c.home != path {
        *c = Catalog {
            home: path.to_owned(),
            ..Catalog::default()
        }
    }
}
/// Download into a sibling temporary file so a failed refresh never truncates the active DB.
#[derive(Clone, Copy, PartialEq)]
pub enum Resource {
    Sites,
    Country,
    Asn,
}
impl Resource {
    pub fn parse(label: &str, filename: &str) -> io::Result<Self> {
        match (label, filename) {
            ("GeoSite", "GeoSite.dat") => Ok(Self::Sites),
            ("MMDB", "geoip.metadb") => Ok(Self::Country),
            ("ASN", "ASN.mmdb") => Ok(Self::Asn),
            _ => Err(invalid("未知的地理库类型或文件名")),
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Self::Sites => "geosite",
            Self::Country => "mmdb",
            Self::Asn => "asn",
        }
    }
    pub fn download(self, home: &Path, url: &str) -> io::Result<tempfile::NamedTempFile> {
        use io::{Read, Write};
        let url = url::Url::parse(url).map_err(|_| invalid("地理库下载地址无效"))?;
        if !matches!(url.scheme(), "https" | "http") || url.host().is_none() {
            return Err(invalid("地理库下载需要 HTTP 或 HTTPS 地址"));
        }
        const LIMIT: u64 = 128 << 20;
        let agent = ureq::AgentBuilder::new()
            .tls_config(crate::transport::Tls::plain())
            .timeout(std::time::Duration::from_secs(90))
            .build();
        let response = agent.get(url.as_str()).call().map_err(|e| match e {
            ureq::Error::Status(status, _) => io::Error::other(format!("地理库下载 HTTP {status}")),
            _ => io::Error::other("地理库网络或证书错误"),
        })?;
        let mut file = tempfile::NamedTempFile::new_in(home)?;
        let size = io::copy(&mut response.into_reader().take(LIMIT + 1), &mut file)?;
        if size == 0 || size > LIMIT {
            return Err(invalid("地理库为空或超过大小限制"));
        }
        file.flush()?;
        if self == Self::Sites {
            let bytes = std::fs::read(file.path())?;
            let db = File::decode(&bytes[..]).map_err(|_| invalid("GeoSite 文件格式错误"))?;
            if db.groups.is_empty() || db.groups.iter().any(|g| g.name.is_empty()) {
                return Err(invalid("GeoSite 缺少域名集合"));
            }
        } else {
            let db = maxminddb::Reader::open_readfile(file.path())
                .map_err(|_| invalid("无效的 MaxMind 数据库"))?;
            let kind = db.metadata().database_type.to_ascii_lowercase();
            let valid = if self == Self::Asn {
                kind.contains("asn")
            } else {
                kind.contains("country") || kind.contains("city") || kind.contains("geoip")
            };
            if !valid {
                return Err(invalid("MaxMind 数据库类型不匹配"));
            }
        }
        Ok(file)
    }
    pub fn invalidate(self) {
        let mut db = DB.lock().unwrap();
        match self {
            Self::Country => db.ip = None,
            Self::Asn => db.asn = None,
            Self::Sites => {
                db.groups = None;
                db.compiled.clear();
            }
        }
    }
}
pub fn ip_db() -> io::Result<Arc<maxminddb::Reader<Vec<u8>>>> {
    let mut c = DB.lock().unwrap();
    if let Some(db) = &c.ip {
        return Ok(db.clone());
    }
    if c.home.as_os_str().is_empty() {
        return Err(invalid("未初始化地理库目录"));
    }
    let db = ["geoip.metadb", "Country.mmdb", "country.mmdb"]
        .iter()
        .find_map(|s| maxminddb::Reader::open_readfile(c.home.join(s)).ok())
        .ok_or(invalid("无法读取 GeoIP 数据库"))?;
    let db = Arc::new(db);
    c.ip = Some(db.clone());
    Ok(db)
}
pub fn country(db: &maxminddb::Reader<Vec<u8>>, ip: IpAddr, match_code: Option<&str>) -> String {
    use serde_json::Value;
    let v = db
        .lookup(ip)
        .and_then(|found| found.decode::<Value>())
        .ok()
        .flatten()
        .unwrap_or(Value::Null);
    let code = v
        .as_str()
        .or_else(|| v["country"]["iso_code"].as_str())
        .or_else(|| {
            v.as_array().and_then(|a| {
                if let Some(c) = match_code {
                    a.iter()
                        .filter_map(Value::as_str)
                        .find(|s| s.eq_ignore_ascii_case(c))
                } else {
                    a.first().and_then(Value::as_str)
                }
            })
        })
        .unwrap_or("");
    code.to_owned()
}
pub fn sites(key: &str) -> io::Result<Arc<Sites>> {
    let key = key.to_ascii_lowercase();
    let mut c = DB.lock().unwrap();
    if let Some(group) = c.compiled.get(&key) {
        return Ok(group.clone());
    }
    if c.groups.is_none() {
        if c.home.as_os_str().is_empty() {
            return Err(invalid("未初始化地理库目录"));
        }
        let path = ["GeoSite.dat", "geosite.dat"]
            .iter()
            .map(|f| c.home.join(f))
            .find(|f| f.is_file())
            .ok_or(invalid("没有 GeoSite 数据库"))?;
        if path.metadata()?.len() > 128 << 20 {
            return Err(invalid("GeoSite 文件过大"));
        }
        let raw = std::fs::read(path)?;
        let file = File::decode(&raw[..]).map_err(|_| invalid("GeoSite 文件格式错误"))?;
        c.groups = Some(
            file.groups
                .into_iter()
                .map(|g| (g.name.to_ascii_lowercase(), g))
                .collect(),
        );
    }
    let (tag, attrs) = key.split_once('@').unwrap_or((&key, ""));
    let group = c
        .groups
        .as_ref()
        .and_then(|g| g.get(tag))
        .ok_or(invalid("GeoSite 数据库没有指定的集合"))?;
    let mut exact = HashSet::new();
    let mut suffix = HashSet::new();
    let mut keyword = vec![];
    let mut patterns = vec![];
    for d in &group.domains {
        if !attrs.split('@').filter(|a| !a.is_empty()).all(|a| {
            let val = a.trim_start_matches('!');
            d.attrs.iter().any(|v| v.key.eq_ignore_ascii_case(val)) != a.starts_with('!')
        }) {
            continue;
        }
        match d.kind {
            0 => keyword.push(d.name.to_ascii_lowercase()),
            1 => patterns.push(d.name.as_str()),
            2 => {
                suffix.insert(d.name.to_ascii_lowercase());
            }
            3 => {
                exact.insert(d.name.to_ascii_lowercase());
            }
            _ => return Err(invalid("未知 GeoSite 域名匹配方式")),
        }
    }
    let regex = regex::RegexSetBuilder::new(patterns)
        .case_insensitive(true)
        .build()
        .map_err(|_| invalid("GeoSite 包含不支持的正则表达式"))?;
    let sites = Arc::new(Sites {
        exact,
        suffix,
        keyword,
        regex,
    });
    c.compiled.insert(key, sites.clone());
    Ok(sites)
}

pub fn asn(ip: IpAddr) -> Option<u32> {
    let db = {
        let mut c = DB.lock().unwrap();
        if c.asn.is_none() {
            c.asn = Some(Arc::new(
                maxminddb::Reader::open_readfile(c.home.join("ASN.mmdb")).ok()?,
            ))
        }
        c.asn.clone()?
    };
    db.lookup(ip)
        .ok()?
        .decode::<maxminddb::geoip2::Asn>()
        .ok()??
        .autonomous_system_number
}

/// 测试用的地理库目录（GeoSite.dat、geoip.metadb、ASN.mmdb）：环境变量 MEOWX_GEODATA_DIR，
/// 缺省是作为子模块放在界面仓库 core/ 下时的 ../assets/data（应用随包的那一份）
#[cfg(test)]
pub(crate) fn test_data_dir() -> PathBuf {
    std::env::var_os("MEOWX_GEODATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets/data"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundled(name: &str) -> PathBuf {
        test_data_dir().join(name)
    }

    /// 随包的地理库（assets/data，首次启动拷进数据目录）要有应用内置规则、测速、连接页用到的集合和查询结果；
    /// 换数据来源（现在是 MetaCubeX/meta-rules-dat）时这里先拦住缺集合、格式不认的情况
    #[test]
    fn bundled_geodata_covers_what_the_app_uses() {
        let raw = std::fs::read(bundled("GeoSite.dat")).unwrap();
        let file = File::decode(&raw[..]).unwrap();
        let names: HashSet<String> = file
            .groups
            .iter()
            .map(|g| g.name.to_ascii_lowercase())
            .collect();
        for tag in [
            "cn",
            "private",
            "geolocation-cn",
            "geolocation-!cn",
            "apple",
            "google",
            "youtube",
            "connectivity-check",
            "category-ntp",
            "gfw",
        ] {
            assert!(names.contains(tag), "GeoSite.dat 缺 {tag}");
        }

        let db = maxminddb::Reader::open_readfile(bundled("geoip.metadb")).unwrap();
        assert_eq!(
            country(&db, "114.114.114.114".parse().unwrap(), Some("cn")),
            "cn"
        );
        assert_eq!(
            country(&db, "192.168.1.1".parse().unwrap(), Some("private")),
            "private"
        );
        assert_ne!(country(&db, "8.8.8.8".parse().unwrap(), Some("cn")), "cn");

        let asn = maxminddb::Reader::open_readfile(bundled("ASN.mmdb")).unwrap();
        let lookup = |ip: &str| {
            asn.lookup(ip.parse().unwrap())
                .unwrap()
                .decode::<maxminddb::geoip2::Asn>()
                .unwrap()
                .and_then(|a| a.autonomous_system_number)
        };
        assert_eq!(lookup("8.8.8.8"), Some(15169));
        assert_eq!(lookup("1.1.1.1"), Some(13335));
    }
}
