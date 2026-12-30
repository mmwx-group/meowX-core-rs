use crate::{
    config::invalid,
    panel_wire::{self as wire, now},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
    time::Duration,
};
use tokio::task::JoinHandle;
const WEEK: i64 = 7 * 86400 * 1000;
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(default)]
pub struct Channel {
    pub base: String,
    pub token: String,
    pub rt: String,
}
impl Channel {
    fn scope(&self) -> String {
        if self.token.is_empty() {
            format!("rt:{:x}", Sha256::digest(self.rt.as_bytes()))
        } else {
            "user".into()
        }
    }
}
fn base(v: &str) -> Option<String> {
    let u = url::Url::parse(v.trim()).ok()?;
    if !matches!(u.scheme(), "https" | "http")
        || u.host().is_none()
        || u.password().is_some()
        || !u.username().is_empty()
    {
        return None;
    }
    Some(u.origin().ascii_serialization())
}
fn rows<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v[k].as_array().map(Vec::as_slice).unwrap_or_default()
}
fn string<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn rev(v: &Value) -> String {
    if v.is_number() {
        v.to_string()
    } else {
        v.as_str().unwrap_or("").into()
    }
}
fn number(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.parse().ok())
}
fn host(v: &str) -> String {
    let s = v.trim().trim_matches(['[', ']']).trim_end_matches('.');
    s.parse::<IpAddr>()
        .map(|i| i.to_canonical().to_string())
        .unwrap_or_else(|_| s.to_ascii_lowercase())
}
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
struct Disk {
    channels: Vec<Channel>,
    active_source: Option<String>,
    items: Vec<Value>,
    subs: Vec<Value>,
    entries: Vec<Value>,
    /// 管理员在本机固定的入口（规格 miaomiaowuC Design/entry-pick.md §2）：`{panel, chainId, ip, pinnedAt}`，一条链至多一个
    pins: Vec<Value>,
}
#[derive(Default)]
struct Hub {
    home: Option<PathBuf>,
    disk: Disk,
    running: bool,
    serial: u64,
    jobs: BTreeMap<Channel, (u64, JoinHandle<()>, bool)>,
    /// 主控通知的素材：apply 在锁里攒下，放锁之后由 take_notices 取走发给 Dart（查当前配置要拿 control 的锁，不能在这把锁里拿）
    notices: Vec<Value>,
    /// 覆盖集合全是 IPv6 而 IPv6 关着、退回 DNS 时记过日志的（主控, 键, rev），同一份覆盖只记一次
    warned: BTreeSet<String>,
}
static HUB: LazyLock<Mutex<Hub>> = LazyLock::new(Default::default);
impl Hub {
    fn commit(&mut self, mut d: Disk) -> io::Result<()> {
        let dir = self
            .home
            .as_ref()
            .ok_or(invalid("panel data directory unavailable"))?;
        d.items
            .retain(|v| number(&v["at"]).unwrap_or(0) >= now() - WEEK);
        d.entries
            .retain(|v| number(&v["updatedAt"]).unwrap_or(0) >= now() - WEEK);
        // 固定跟着它那条覆盖记录走：记录过期 / 被清（退出登录）就一起清，不提醒
        let entries = &d.entries;
        d.pins.retain(|p| {
            entries
                .iter()
                .any(|e| e["source"] == p["panel"] && e["chainId"] == p["chainId"])
        });
        let mut f = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut f, &d)?;
        f.flush()?;
        f.as_file().sync_all()?;
        f.persist(dir.join("meowx-panel-state.json"))?;
        self.disk = d;
        Ok(())
    }
    fn sync(&mut self, kick: bool) {
        let want: BTreeSet<_> = if self.running {
            self.disk.channels.iter().cloned().collect()
        } else {
            BTreeSet::new()
        };
        self.jobs.retain(|ch, (_, task, connected)| {
            let keep = want.contains(ch) && (!kick || *connected);
            if !keep {
                task.abort()
            }
            keep
        });
        for ch in want {
            if self.jobs.contains_key(&ch) {
                continue;
            }
            self.serial += 1;
            let id = self.serial;
            let task = crate::control::RT.spawn(worker(ch.clone(), id));
            self.jobs.insert(ch, (id, task, false));
        }
    }
}
pub fn home(path: &Path) -> io::Result<()> {
    let mut h = HUB.lock().unwrap();
    if h.home.as_deref() == Some(path) {
        return Ok(());
    }
    let d = match std::fs::read(path.join("meowx-panel-state.json")) {
        // 这份缓存可由应用重新同步。损坏时不回退到旧登录，也不在启动时改写原文件。
        // 下一次 configure 正常提交后再原子替换，日志不包含原文或解析错误里的凭据。
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|_| {
            crate::observe::log("warning", "主控同步缓存损坏，等待应用重新同步");
            Disk::default()
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let read = |file: &str| {
                std::fs::read(path.join(file))
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .unwrap_or_default()
            };
            let config = read("meowx-realtime.json");
            Disk {
                channels: channels(&config),
                items: rows(&read("realtime-pending.json"), "items").to_vec(),
                ..Disk::default()
            }
        }
        Err(e) => return Err(e),
    };
    for (_, (_, task, _)) in std::mem::take(&mut h.jobs) {
        task.abort()
    }
    h.home = Some(path.to_owned());
    h.disk = d;
    h.sync(false);
    Ok(())
}
pub fn running(on: bool) {
    let mut h = HUB.lock().unwrap();
    h.running = on;
    h.sync(false)
}
fn channels(v: &Value) -> Vec<Channel> {
    let mut out = BTreeSet::new();
    for c in rows(v, "channels") {
        let Some(base) = base(string(c, "base")) else {
            continue;
        };
        let token = string(c, "token").trim().to_owned();
        let rt = if token.is_empty() {
            string(c, "rt").trim().into()
        } else {
            String::new()
        };
        if !token.is_empty() || !rt.is_empty() {
            out.insert(Channel { base, rt, token });
        }
    }
    out.into_iter().collect()
}
fn upsert(v: &mut Vec<Value>, item: Value) {
    v.retain(|x| x["base"] != item["base"] || x["key"] != item["key"]);
    v.push(item)
}
fn status(ch: &Channel, id: u64, on: bool) {
    if let Some(job) = HUB.lock().unwrap().jobs.get_mut(ch) {
        if job.0 == id {
            job.2 = on
        }
    }
}
async fn worker(ch: Channel, id: u64) {
    let Ok(key) = wire::license() else { return };
    let push = |v, at| {
        let (acks, notices) = {
            let mut h = HUB.lock().unwrap();
            if !h.jobs.get(&ch).is_some_and(|j| j.0 == id) {
                return Err(invalid("panel channel superseded"));
            }
            let acks = apply(&mut h, &ch, v, at);
            (acks, std::mem::take(&mut h.notices))
        };
        if !notices.is_empty() {
            let nodes: Vec<_> = crate::control::config()
                .iter()
                .flat_map(|cfg| cfg.proxies.iter().map(|p| (host(&p.server), p.port)))
                .collect();
            for n in notices {
                crate::observe::push("meowPanelEvent", notice(n, &nodes))
            }
        }
        acks
    };
    let ws = async {
        let mut delay = 1;
        loop {
            let started = tokio::time::Instant::now();
            let _ = wire::listen(&ch, &key, || status(&ch, id, true), push).await;
            status(&ch, id, false);
            if started.elapsed() > Duration::from_secs(30) {
                delay = 1
            }
            tokio::time::sleep(Duration::from_secs(delay)).await;
            delay = (delay * 2).min(300)
        }
    };
    let poll = async {
        loop {
            let connected = HUB.lock().unwrap().jobs.get(&ch).is_some_and(|j| j.2);
            if !connected {
                let _ = tokio::time::timeout(Duration::from_secs(30), wire::pull(&ch, &key, push))
                    .await;
            }
            tokio::time::sleep(Duration::from_secs(300)).await;
        }
    };
    tokio::join!(ws, poll);
}
/// 主控通知的素材（规格 miaomiaowuC Design/panel-notices.md，消息形状同 Go 内核的 panelrt.NoticeEvent）：
/// 内核只把「刚发生的事」交给 Dart（`meowPanelEvent`），文字、开关、节流与发系统通知都在 Dart。
/// - 入口切换：经 WS 推来的 entry_failover 换上了（rev 比手上的大）就交一条，带上 IP 变没变、入口端口变没变、
///   键在不在当前配置里（这一项在这里补全：apply 只知道是不是当前订阅的主控，节点要看当前配置，`nodes` = 各节点的 (server, 端口)）；
/// - 文字：不认识的 type 带非空 title 的消息；
/// - po0_changed：主控改了 po0 配置，Dart 据此重拉列表，不发通知。
///
/// 连上时的快照与拉取来的（都是 *_snapshot）不交：不是刚发生的事。
fn notice(mut n: Value, nodes: &[(String, u16)]) -> Value {
    if n["kind"] == "entry" {
        let ports = n.as_object_mut().and_then(|o| o.remove("ports"));
        let ports = ports.as_ref().and_then(Value::as_array);
        let used = nodes.iter().any(|(server, port)| {
            n["server"] == server.as_str() && ports.is_none_or(|a| a.iter().any(|v| v == port))
        });
        n["inConfig"] = json!(n["inConfig"] == true && used);
    }
    n
}
fn apply(h: &mut Hub, c: &Channel, v: Value, at: i64) -> io::Result<Vec<Value>> {
    let kind = string(&v, "type");
    let mut d = h.disk.clone();
    let mut events = Vec::new();
    let mut acks = Vec::new();
    let mut notices = Vec::new();
    let mut released = Vec::new();
    match kind {
        "sub_snapshot" | "subscription_changed" => {
            let fallback = json!({"key":"","rev":v["rev"]});
            let changes = if kind == "subscription_changed" && v["subs"].is_null() {
                std::slice::from_ref(&fallback)
            } else {
                rows(&v, "subs")
            };
            for change in changes {
                let key = string(change, "key");
                if key.is_empty() && !std::ptr::eq(change, &fallback) {
                    continue;
                }
                let r = rev(&change["rev"]);
                let item = json!({"base":c.base,"key":key,"rev":r,"at":now()});
                if d.items.iter().chain(&d.subs).any(|x| {
                    x["base"] == c.base
                        && x["key"] == key
                        && (x["rev"] == r
                            && (!r.is_empty() || number(&x["at"]).unwrap_or(0) > now() - 2000)
                            || number(&x["at"]).unwrap_or(0) > at)
                }) {
                    continue;
                }
                upsert(&mut d.items, item.clone());
                upsert(&mut d.subs, item.clone());
                events.push(item);
            }
        }
        "entry_snapshot" | "entry_failover" => {
            let snapshot = kind == "entry_snapshot";
            if snapshot && !v["entries"].is_array() {
                return Ok(acks);
            }
            let list = if snapshot {
                rows(&v, "entries")
            } else {
                std::slice::from_ref(&v)
            };
            let scope = c.scope();
            let mut seen = BTreeSet::new();
            for row in list {
                let server = host(string(row, if snapshot { "server" } else { "domain" }));
                if server.is_empty() {
                    continue;
                }
                let ipfield = if snapshot { "ips" } else { "healthyIPs" };
                if !row[ipfield].is_array() {
                    continue;
                }
                let ips: Vec<_> = rows(row, ipfield)
                    .iter()
                    .filter_map(|v| v.as_str()?.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                    .map(|ip| ip.to_canonical().to_string())
                    .collect();
                if ips.is_empty() && !rows(row, ipfield).is_empty() {
                    continue;
                }
                seen.insert(server.clone());
                let r = number(&row["rev"]).unwrap_or(at);
                let chain = number(&row["chainId"]).unwrap_or(0);
                let old = d.entries.iter_mut().find(|e| {
                    e["source"] == c.base && e["server"] == server && e["scope"] == scope
                });
                if old
                    .as_ref()
                    .is_some_and(|o| number(&o["rev"]).unwrap_or(0) > r)
                {
                    continue;
                }
                let ports = if row.get("ports").is_some() {
                    Some(
                        rows(row, "ports")
                            .iter()
                            .filter_map(number)
                            .filter(|p| (1..=65535).contains(p))
                            .collect::<Vec<_>>(),
                    )
                } else {
                    None
                };
                let same_rev = old.as_ref().is_some_and(|o| number(&o["rev"]) == Some(r));
                let e = json!({"source":c.base,"scope":scope,"server":server,"rev":r,"chainId":chain,"ips":ips,"ports":ports,"names":row["names"],
                    "candidates":candidates(row),"group":trimmed(row,"group"),"strategy":trimmed(row,"strategy"),"updatedAt":now()});
                // 推送来的、rev 比手上大的（或第一次见的键）：交给 Dart 判断要不要通知
                if !snapshot
                    && old
                        .as_ref()
                        .is_none_or(|o| number(&o["rev"]).unwrap_or(0) < r)
                {
                    let ipset = |v: &Value| {
                        rows(v, "ips")
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect::<BTreeSet<_>>()
                    };
                    let portset = |v: &Value| {
                        v["ports"]
                            .as_array()
                            .map(|a| a.iter().filter_map(number).collect::<BTreeSet<_>>())
                    };
                    // 第一次见的键：有 IP 就算变了；端口只在覆盖还在用（新旧有一边有 IP）时才算变
                    let (ips_changed, ports_changed) = match old.as_deref() {
                        Some(o) => (
                            ipset(o) != ipset(&e),
                            portset(o) != portset(&e)
                                && !(rows(o, "ips").is_empty() && ips.is_empty()),
                        ),
                        None => (!ips.is_empty(), false),
                    };
                    let mut unique: Vec<&String> = Vec::new();
                    for ip in &ips {
                        if !unique.contains(&ip) {
                            unique.push(ip)
                        }
                    }
                    let names: serde_json::Map<String, Value> = row["names"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .filter_map(|(k, v)| {
                            let ip = k.trim().trim_matches(['[', ']']).parse::<IpAddr>().ok()?;
                            let ip = ip.to_canonical().to_string();
                            let name = v.as_str()?.trim();
                            (ips.contains(&ip) && !name.is_empty()).then(|| (ip, json!(name)))
                        })
                        .collect();
                    notices.push(json!({"kind":"entry","base":c.base,"server":server,"ips":unique,"names":names,
                        "reason":string(row,"reason").trim(),"ipsChanged":ips_changed,"portsChanged":ports_changed,
                        "ports":e["ports"],"inConfig":d.active_source.as_deref()==Some(c.base.as_str())}));
                }
                if let Some(old) = old {
                    *old = e
                } else {
                    d.entries.push(e)
                }
                // 同一个 rev 的推送（主控补名称 / 候选入口健康变了，reason:"probe"）不算变更、不回执
                if row.get("rev").is_some() && !(same_rev && !snapshot) {
                    acks.push(json!({"type":"entry_ack","chainId":chain,"rev":r}));
                }
            }
            if snapshot && v["ready"] == true {
                d.entries.retain(|e| {
                    e["source"] != c.base
                        || (scope != "user" && e["scope"] != scope)
                        || number(&e["updatedAt"]).unwrap_or(0) > at
                        || seen.contains(string(e, "server"))
                });
            }
            // 自动回退（规格 §2）：这个主控的更新之后，固定的入口不健康 / 移出入口组 / 链没了 → 清掉固定、日志、交给界面提醒。
            // 清掉之后就不在表里了，同一个固定只回退一次
            let entries = &d.entries;
            d.pins.retain(|p| {
                if p["panel"] != c.base.as_str() {
                    return true;
                }
                match pin_check(entries, p) {
                    None => true,
                    Some(reason) => {
                        released.push((p.clone(), reason));
                        false
                    }
                }
            });
        }
        // 主控改了 po0 配置：只告诉 Dart 去重拉列表，消息本身不带内容（规格 miaomiaowuC Design/po0-v2-clients.md §5）
        "po0_changed" => {
            h.notices.push(json!({"kind":"po0_changed","base":c.base}));
            return Ok(acks);
        }
        _ => {
            // 不认识的 type：带标题的交给 Dart 发通知，其余照旧忽略
            let title = string(&v, "title").trim();
            if !title.is_empty() {
                h.notices.push(json!({"kind":"text","base":c.base,"type":kind,"title":title,"body":string(&v,"body").trim()}));
            }
            return Ok(acks);
        }
    }
    // 回退提醒要用回退前的记录（链没了的那种，记录在 d 里已经删掉了，名称从旧表找）
    let releases: Vec<Value> = released
        .iter()
        .map(|(p, reason)| release_event(&h.disk.entries, &d.entries, p, reason))
        .collect();
    if d.items != h.disk.items || d.entries != h.disk.entries || d.pins != h.disk.pins {
        h.commit(d)?
    }
    for ev in releases {
        crate::observe::log(
            "warning",
            &format!(
                "[Entry] chain {}：固定的入口 {} 不可用（{}），{}",
                ev["chainId"],
                label(string(&ev, "name"), string(&ev, "ip")),
                match string(&ev, "reason") {
                    "unhealthy" => "主控判定异常",
                    "removed" => "已移出入口组",
                    _ => "链已删除",
                },
                follow_text(&ev["follow"])
            ),
        );
        crate::observe::push("meowEntryPinReleased", ev)
    }
    h.notices.extend(notices);
    for item in events {
        crate::observe::push("meowSubChanged", item)
    }
    Ok(acks)
}
fn trimmed(v: &Value, k: &str) -> Value {
    match v[k].as_str().map(str::trim) {
        Some(s) if !s.is_empty() => json!(s),
        _ => Value::Null,
    }
}
fn canonical_ip(v: &Value) -> Option<IpAddr> {
    v.as_str()?
        .trim()
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}
/// 候选入口（规格 §1，只有管理员的连接才有）：`[{ip, name?, healthy, exitMs?}]`，按主控给的顺序、IP 去重；
/// 消息里没有这个字段 = null（普通用户、老主控、单台入口组）
fn candidates(row: &Value) -> Value {
    let Some(list) = row["candidates"].as_array() else {
        return Value::Null;
    };
    let mut out: Vec<Value> = Vec::new();
    for c in list {
        let Some(ip) = canonical_ip(&c["ip"]) else {
            continue;
        };
        let ip = ip.to_string();
        if out.iter().any(|x| x["ip"] == ip.as_str()) {
            continue;
        }
        let mut v = json!({"ip":ip,"healthy":c["healthy"] == true});
        if let Value::String(name) = trimmed(c, "name") {
            v["name"] = json!(name)
        }
        if let Some(ms) = number(&c["exitMs"]).filter(|m| *m >= 0) {
            v["exitMs"] = json!(ms)
        }
        out.push(v)
    }
    json!(out)
}
/// 「名称（IP）」，没有名称只写 IP
fn label(name: &str, ip: &str) -> String {
    if name.is_empty() {
        ip.to_owned()
    } else {
        format!("{name}（{ip}）")
    }
}
/// 这条链（主控 panel + chainId）用来判固定的那条记录：带候选入口的里面 rev 最大的
fn chain_record<'a>(entries: &'a [Value], panel: &Value, chain: &Value) -> Option<&'a Value> {
    entries
        .iter()
        .filter(|e| &e["source"] == panel && &e["chainId"] == chain && e["candidates"].is_array())
        .max_by_key(|e| number(&e["rev"]).unwrap_or(0))
}
/// 固定的入口还能不能用：None = 能用，否则回退原因（unhealthy / removed / deleted）
fn pin_check(entries: &[Value], pin: &Value) -> Option<&'static str> {
    if !entries
        .iter()
        .any(|e| e["source"] == pin["panel"] && e["chainId"] == pin["chainId"])
    {
        return Some("deleted");
    }
    let Some(rec) = chain_record(entries, &pin["panel"], &pin["chainId"]) else {
        // 记录还在、但不再带候选（入口组只剩一台）= 移出入口组
        return Some("removed");
    };
    match rows(rec, "candidates")
        .iter()
        .find(|c| c["ip"] == pin["ip"])
    {
        None => Some("removed"),
        Some(c) if c["healthy"] != true => Some("unhealthy"),
        _ => None,
    }
}
/// 主控现在用的入口：「名称（IP）」列表（这条链最新那次决定的发布集合；同一条链有几个键时取 rev 最大的那几条）
fn following(entries: &[Value], panel: &Value, chain: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let of_chain = || {
        entries
            .iter()
            .filter(move |e| &e["source"] == panel && &e["chainId"] == chain)
    };
    let latest = of_chain().filter_map(|e| number(&e["rev"])).max();
    for e in of_chain().filter(|e| number(&e["rev"]) == latest) {
        for ip in rows(e, "ips").iter().filter_map(Value::as_str) {
            let l = label(e["names"][ip].as_str().unwrap_or("").trim(), ip);
            if !out.contains(&l) {
                out.push(l)
            }
        }
    }
    out
}
fn follow_text(follow: &Value) -> String {
    let list: Vec<&str> = rows_of(follow).iter().filter_map(Value::as_str).collect();
    if list.is_empty() {
        "回到跟随主控".into()
    } else {
        format!("回到跟随主控（{}）", list.join("、"))
    }
}
fn rows_of(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
/// 交给界面的「入口固定已解除」事件（`meowEntryPinReleased`）
fn release_event(before: &[Value], after: &[Value], pin: &Value, reason: &str) -> Value {
    let name = before
        .iter()
        .chain(after)
        .filter(|e| e["source"] == pin["panel"] && e["chainId"] == pin["chainId"])
        .flat_map(|e| rows(e, "candidates"))
        .filter(|c| c["ip"] == pin["ip"])
        .find_map(|c| c["name"].as_str())
        .unwrap_or("");
    let group = before
        .iter()
        .chain(after)
        .find(|e| {
            e["source"] == pin["panel"] && e["chainId"] == pin["chainId"] && e["group"].is_string()
        })
        .map(|e| e["group"].clone())
        .unwrap_or(Value::Null);
    json!({"panel":pin["panel"],"chainId":pin["chainId"],"ip":pin["ip"],"name":name,"group":group,"reason":reason,
        "follow":following(after,&pin["panel"],&pin["chainId"]),"at":now()})
}
/// 这条覆盖记录现在生效的固定 IP：有这条链的固定、且固定的 IP 是这条记录里健康的候选
fn pinned_ip<'a>(d: &'a Disk, e: &Value) -> Option<&'a str> {
    let pin = d
        .pins
        .iter()
        .find(|p| p["panel"] == e["source"] && p["chainId"] == e["chainId"])?;
    rows(e, "candidates")
        .iter()
        .any(|c| c["ip"] == pin["ip"] && c["healthy"] == true)
        .then(|| pin["ip"].as_str())
        .flatten()
}
fn eligible(e: &Value, server: &str, port: u16) -> bool {
    e["server"] == server
        && number(&e["updatedAt"]).unwrap_or(0) > now() - WEEK
        && (e["ports"].is_null() || rows(e, "ports").iter().any(|v| v == port))
}
/// 节点（server + 端口）现在生效的入口覆盖：主控指定的入口 IP（IPv4 与 IPv6 都有），本机固定了入口时只有固定的那个。
/// [ipv6] = 配置的 `ipv6` 开关：关着时去掉 IPv6 入口；去掉之后一个都不剩就当没有覆盖（退回 DNS / 原地址），记一行日志，
/// 免得拨号拿着空集合直接失败。固定的是 IPv6 而 IPv6 关着时不用固定，照旧用主控的集合（固定本身留着）。
pub fn override_ips(server: &str, port: u16, ipv6: bool) -> Option<Vec<IpAddr>> {
    let mut h = HUB.lock().unwrap();
    let key = host(server);
    let mut matches = h.disk.entries.iter().filter(|e| {
        h.disk.active_source.as_deref() == e["source"].as_str()
            && eligible(e, &key, port)
            && h.disk
                .channels
                .iter()
                .any(|c| c.base == e["source"] && (c.scope() == e["scope"] || !c.token.is_empty()))
    });
    let mut best = matches.next()?;
    for e in matches {
        if e["source"] != best["source"] {
            return None;
        }
        if number(&e["rev"]) > number(&best["rev"]) {
            best = e
        }
    }
    // 本机固定（规格 §2）：同一条链的节点都只用固定的那个入口；不改主控的覆盖本身
    if let Some(ip) = pinned_ip(&h.disk, best)
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .filter(|ip| ipv6 || ip.is_ipv4())
    {
        return Some(vec![ip]);
    }
    let all: Vec<IpAddr> = rows(best, "ips")
        .iter()
        .filter_map(|v| v.as_str()?.parse().ok())
        .collect();
    if all.is_empty() {
        return None;
    }
    let usable: Vec<IpAddr> = all.into_iter().filter(|ip| ipv6 || ip.is_ipv4()).collect();
    if usable.is_empty() {
        let mark = format!("{}|{}|{}", best["source"], key, best["rev"]);
        if h.warned.len() > 256 {
            h.warned.clear()
        }
        if h.warned.insert(mark) {
            crate::observe::log(
                "warning",
                &format!("[Entry] {key}：主控指定的入口全是 IPv6，而 IPv6 已关闭，这个节点照旧按原地址连"),
            );
        }
        return None;
    }
    Some(usable)
}
pub fn action(v: &Value, cfg: Option<&crate::config::Config>) -> io::Result<Value> {
    let mut h = HUB.lock().unwrap();
    let op = string(v, "op");
    let mut d = h.disk.clone();
    match op {
        "configure" | "note" => {
            if op == "configure" {
                d.channels = channels(v);
                d.active_source = base(string(v, "activeSource"));
            }
            for x in rows(v, "subs") {
                if let Some(b) = base(string(x, "base")) {
                    let k = string(x, "key");
                    let r = rev(&x["rev"]);
                    if !k.is_empty() && !r.is_empty() {
                        upsert(&mut d.subs, json!({"base":b,"key":k,"rev":r}));
                    }
                }
            }
            h.commit(d)?;
            h.sync(false);
            Ok(json!({}))
        }
        "pending" => Ok(
            json!({"items":d.items.iter().filter(|x|number(&x["at"]).unwrap_or(0)>now()-WEEK).collect::<Vec<_>>()}),
        ),
        "ack" => {
            let n = d.items.len();
            d.items.retain(|x| {
                !rows(v, "items")
                    .iter()
                    .any(|y| ["base", "key", "rev"].iter().all(|k| x[*k] == y[*k]))
            });
            let removed = n - d.items.len();
            if removed > 0 {
                h.commit(d)?
            }
            Ok(json!({"removed":removed}))
        }
        "kick" => {
            h.sync(true);
            Ok(json!({}))
        }
        "status" => Ok(
            json!({"running":h.running,"status":h.jobs.iter().map(|(ch,(_,_,on))|json!({"base":ch.base,"state":if *on{"connected"}else{"connecting"}})).collect::<Vec<_>>()}),
        ),
        "entries" => {
            let mut out = Vec::new();
            let pins = d.pins.clone();
            for mut e in d.entries.clone() {
                if number(&e["updatedAt"]).unwrap_or(0) < now() - WEEK || rows(&e, "ips").is_empty()
                {
                    continue;
                }
                let active = d.active_source.as_deref() == e["source"].as_str()
                    && cfg.is_some_and(|cfg| {
                        cfg.proxies
                            .iter()
                            .any(|p| eligible(&e, &host(&p.server), p.port))
                    })
                    && d.channels.iter().any(|c| {
                        c.base == e["source"] && (c.scope() == e["scope"] || !c.token.is_empty())
                    });
                e["active"] = json!(active);
                // 这条链的本机固定（不论这条记录里它还健不健康，界面按候选的 healthy 自己画）
                if let Some(p) = pins
                    .iter()
                    .find(|p| p["panel"] == e["source"] && p["chainId"] == e["chainId"])
                {
                    e["pinned"] = p["ip"].clone();
                    e["pinnedAt"] = p["pinnedAt"].clone();
                }
                e.as_object_mut().unwrap().remove("scope");
                out.push(e);
            }
            Ok(json!({"entries":out}))
        }
        "pin" => {
            let chain = number(&v["chainId"])
                .filter(|c| *c > 0)
                .ok_or(invalid("缺少 chainId"))?;
            let ip = canonical_ip(&v["ip"]).ok_or(invalid("无效的入口 IP"))?;
            if ip.is_ipv6() && cfg.is_some_and(|c| !c.ipv6) {
                return Err(invalid("IPv6 已关闭，不能固定 IPv6 入口"));
            }
            let ip = ip.to_string();
            let chain_v = json!(chain);
            // 优先当前订阅的主控那份；只有带候选入口（管理员的连接）的记录才能选
            let rec = d
                .entries
                .iter()
                .filter(|e| e["chainId"] == chain_v && e["candidates"].is_array())
                .max_by_key(|e| {
                    (
                        d.active_source.as_deref() == e["source"].as_str(),
                        number(&e["rev"]).unwrap_or(0),
                    )
                })
                .ok_or(invalid("这条链没有可选的入口"))?;
            let cand = rows(rec, "candidates")
                .iter()
                .find(|c| c["ip"] == ip.as_str())
                .ok_or(invalid("这个 IP 不是这条链的入口"))?;
            if cand["healthy"] != true {
                return Err(invalid("这个入口主控判定不可用"));
            }
            let name = string(cand, "name").to_owned();
            let panel = rec["source"].clone();
            d.pins
                .retain(|p| !(p["panel"] == panel && p["chainId"] == chain_v));
            d.pins
                .push(json!({"panel":panel,"chainId":chain,"ip":ip,"pinnedAt":now()}));
            h.commit(d)?;
            crate::observe::log(
                "info",
                &format!(
                    "[Entry] chain {chain}：固定入口 {}，只在这台设备",
                    label(&name, &ip)
                ),
            );
            Ok(json!({}))
        }
        "unpin" => {
            let chain = json!(number(&v["chainId"]).ok_or(invalid("缺少 chainId"))?);
            let n = d.pins.len();
            d.pins.retain(|p| p["chainId"] != chain);
            let removed = n - d.pins.len();
            if removed > 0 {
                let follow: Vec<String> = h
                    .disk
                    .pins
                    .iter()
                    .filter(|p| p["chainId"] == chain)
                    .flat_map(|p| following(&d.entries, &p["panel"], &chain))
                    .collect();
                h.commit(d)?;
                let tail = if follow.is_empty() {
                    String::new()
                } else {
                    format!("（{}）", follow.join("、"))
                };
                crate::observe::log(
                    "info",
                    &format!("[Entry] chain {chain}：恢复跟随主控{tail}"),
                );
            }
            Ok(json!({"removed":removed}))
        }
        "clear" => {
            let b = base(string(v, "source")).ok_or(invalid("invalid panel source"))?;
            let n = d.entries.len();
            d.entries.retain(|x| x["source"] != b);
            d.pins.retain(|x| x["panel"] != b.as_str());
            let cleared = n - d.entries.len();
            if cleared > 0 {
                h.commit(d)?
            }
            Ok(json!({"cleared":cleared}))
        }
        _ => Err(invalid("unknown panel action")),
    }
}

/// 本机到这条链各健康候选入口的 TCP 建连耗时（规格 §2「本机到入口的延迟」）：直连（不进自己的隧道、绑物理网卡，
/// 同内核自己的出站）连 `ip:ports[0]`，2 秒超时、并发。回 `{"results":[{ip, ms?}]}`，ms 缺 = 超时 / 连不上。
pub async fn probe(arg: &Value) -> io::Result<Value> {
    probe_with(arg, Duration::from_secs(2)).await
}
async fn probe_with(arg: &Value, limit: Duration) -> io::Result<Value> {
    let chain = json!(number(&arg["chainId"])
        .filter(|c| *c > 0)
        .ok_or(invalid("缺少 chainId"))?);
    let (ips, port, server) = {
        let h = HUB.lock().unwrap();
        let rec = h
            .disk
            .entries
            .iter()
            .filter(|e| e["chainId"] == chain && e["candidates"].is_array())
            .max_by_key(|e| {
                (
                    h.disk.active_source.as_deref() == e["source"].as_str(),
                    number(&e["rev"]).unwrap_or(0),
                )
            })
            .ok_or(invalid("这条链没有可选的入口"))?;
        let ips: Vec<IpAddr> = rows(rec, "candidates")
            .iter()
            .filter(|c| c["healthy"] == true)
            .filter_map(|c| canonical_ip(&c["ip"]))
            .collect();
        let port = rows(rec, "ports")
            .first()
            .and_then(number)
            .filter(|p| (1..=65535).contains(p))
            .map(|p| p as u16);
        (ips, port, string(rec, "server").to_owned())
    };
    // 老主控没给入口端口：用当前配置里这个入口键的节点端口
    let port = match port {
        Some(p) => p,
        None => crate::control::config()
            .and_then(|cfg| {
                cfg.proxies
                    .iter()
                    .find(|p| host(&p.server) == server)
                    .map(|p| p.port)
            })
            .ok_or(invalid("不知道这条链的入口端口"))?,
    };
    let results = futures_util::future::join_all(ips.into_iter().map(|ip| async move {
        let mut v = json!({"ip":ip.to_string()});
        if let Some(ms) = connect_ms(std::net::SocketAddr::new(ip, port), limit).await {
            v["ms"] = json!(ms)
        }
        v
    }))
    .await;
    Ok(json!({"results":results}))
}
async fn connect_ms(addr: std::net::SocketAddr, limit: Duration) -> Option<u64> {
    use crate::relay::Network;
    let s = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()
    } else {
        tokio::net::TcpSocket::new_v6()
    }
    .ok()?;
    crate::ingress::SystemNet
        .protect_to(crate::socket::handle(&s), addr.ip())
        .ok()?;
    let start = std::time::Instant::now();
    tokio::time::timeout(limit, s.connect(addr))
        .await
        .ok()?
        .ok()?;
    Some((start.elapsed().as_millis() as u64).max(1))
}

#[cfg(test)]
pub(super) async fn test_probe(arg: &Value, limit: Duration) -> io::Result<Value> {
    probe_with(arg, limit).await
}
#[cfg(test)]
pub(super) fn test_apply(c: &Channel, v: Value, at: i64) -> io::Result<Vec<Value>> {
    apply(&mut HUB.lock().unwrap(), c, v, at)
}
/// 取走 apply 攒下的通知素材，按「当前配置里的节点」补全（同 worker 里发给 Dart 之前做的）
#[cfg(test)]
pub(super) fn test_notices(nodes: &[(&str, u16)]) -> Vec<Value> {
    let nodes: Vec<_> = nodes.iter().map(|(s, p)| (host(s), *p)).collect();
    std::mem::take(&mut HUB.lock().unwrap().notices)
        .into_iter()
        .map(|n| notice(n, &nodes))
        .collect()
}
