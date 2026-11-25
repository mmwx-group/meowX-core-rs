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
    net::{IpAddr, Ipv4Addr},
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
}
#[derive(Default)]
struct Hub {
    home: Option<PathBuf>,
    disk: Disk,
    running: bool,
    serial: u64,
    jobs: BTreeMap<Channel, (u64, JoinHandle<()>, bool)>,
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
        Ok(b) => serde_json::from_slice(&b)?,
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
        let mut h = HUB.lock().unwrap();
        if !h.jobs.get(&ch).is_some_and(|j| j.0 == id) {
            return Err(invalid("panel channel superseded"));
        }
        apply(&mut h, &ch, v, at)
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
fn apply(h: &mut Hub, c: &Channel, v: Value, at: i64) -> io::Result<Vec<Value>> {
    let kind = string(&v, "type");
    let mut d = h.disk.clone();
    let mut events = Vec::new();
    let mut acks = Vec::new();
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
                let e = json!({"source":c.base,"scope":scope,"server":server,"rev":r,"chainId":chain,"ips":ips,"ports":ports,"names":row["names"],"updatedAt":now()});
                if let Some(old) = old {
                    *old = e
                } else {
                    d.entries.push(e)
                }
                if row.get("rev").is_some() {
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
        }
        _ => return Ok(acks),
    }
    if d.items != h.disk.items || d.entries != h.disk.entries {
        h.commit(d)?
    }
    for item in events {
        crate::observe::push("meowSubChanged", item)
    }
    Ok(acks)
}
fn eligible(e: &Value, server: &str, port: u16) -> bool {
    e["server"] == server
        && number(&e["updatedAt"]).unwrap_or(0) > now() - WEEK
        && (e["ports"].is_null() || rows(e, "ports").iter().any(|v| v == port))
}
pub fn override_ips(server: &str, port: u16) -> Option<Vec<Ipv4Addr>> {
    let h = HUB.lock().unwrap();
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
    if rows(best, "ips").is_empty() {
        return None;
    }
    Some(
        rows(best, "ips")
            .iter()
            .filter_map(|v| v.as_str()?.parse().ok())
            .collect(),
    )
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
            for mut e in d.entries {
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
                e.as_object_mut().unwrap().remove("scope");
                out.push(e);
            }
            Ok(json!({"entries":out}))
        }
        "clear" => {
            let b = base(string(v, "source")).ok_or(invalid("invalid panel source"))?;
            let n = d.entries.len();
            d.entries.retain(|x| x["source"] != b);
            let cleared = n - d.entries.len();
            if cleared > 0 {
                h.commit(d)?
            }
            Ok(json!({"cleared":cleared}))
        }
        _ => Err(invalid("unknown panel action")),
    }
}

#[cfg(test)]
pub(super) fn test_apply(c: &Channel, v: Value, at: i64) -> io::Result<Vec<Value>> {
    apply(&mut HUB.lock().unwrap(), c, v, at)
}
