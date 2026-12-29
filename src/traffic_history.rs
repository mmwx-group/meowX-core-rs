use super::{Connection, ACTIVE};
use chrono::{Duration, Local, NaiveDate};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{atomic::Ordering::Relaxed, LazyLock, Mutex, Once},
};

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(super) struct Key {
    day: String,
    app: String,
    node: String,
    via: String,
    network: String,
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Usage {
    up: u64,
    down: u64,
    flows: u64,
}
impl Usage {
    fn add(&mut self, n: &Self) {
        self.up = self.up.saturating_add(n.up);
        self.down = self.down.saturating_add(n.down);
        self.flows = self.flows.saturating_add(n.flows);
    }
}
#[derive(Serialize, Deserialize)]
pub struct Row {
    #[serde(flatten)]
    key: Key,
    #[serde(flatten)]
    usage: Usage,
}
#[derive(Default)]
struct Ledger {
    home: Option<PathBuf>,
    enabled: bool,
    network: String,
    pending: BTreeMap<Key, Usage>,
}
static LEDGER: LazyLock<Mutex<Ledger>> = LazyLock::new(Default::default);
const DAYS: i64 = 30;
const DAILY_KEYS: usize = 256;
fn day() -> NaiveDate {
    Local::now().date_naive()
}
fn label(s: &str) -> String {
    if s.contains("://") || s.contains('?') || s.contains('@') {
        return "已隐藏".into();
    }
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}
fn merge(rows: &mut BTreeMap<Key, Usage>, mut key: Key, n: &Usage) {
    if !rows.contains_key(&key)
        && rows
            .range(
                Key {
                    day: key.day.clone(),
                    ..Default::default()
                }..,
            )
            .take_while(|(k, _)| k.day == key.day)
            .take(DAILY_KEYS)
            .count()
            >= DAILY_KEYS
    {
        key = Key {
            day: key.day,
            app: "其他".into(),
            ..Default::default()
        };
    }
    rows.entry(key).or_default().add(n);
}
impl Ledger {
    fn sample(&mut self, c: &Connection, date: &str) {
        let up = c.counts.up.load(Relaxed);
        let down = c.counts.down.load(Relaxed);
        let mut last = c.accounted.lock().unwrap();
        let n = Usage {
            up: up.saturating_sub(last.0),
            down: down.saturating_sub(last.1),
            flows: u64::from(!last.2),
        };
        *last = (up, down, true);
        if self.home.is_none() || !self.enabled || n.up == 0 && n.down == 0 && n.flows == 0 {
            return;
        }
        let m = &c.metadata;
        let key = Key {
            day: date.into(),
            app: label(m["metadata"]["process"].as_str().unwrap_or("")),
            node: label(m["chains"][0].as_str().unwrap_or("")),
            via: c
                .hops
                .0
                .lock()
                .unwrap()
                .last()
                .map(|s| label(s))
                .unwrap_or_default(),
            network: self.network.clone(),
        };
        merge(&mut self.pending, key, &n);
    }
    fn active(&mut self) {
        let date = day().to_string();
        for c in ACTIVE.lock().unwrap().values() {
            self.sample(c, &date);
        }
    }
    fn file(&mut self, want_rows: bool) -> io::Result<Vec<Row>> {
        let Some(home) = &self.home else {
            return Ok(vec![]);
        };
        if self.pending.is_empty() && !want_rows {
            return Ok(vec![]);
        }
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(home.join("traffic-days.lock"))?;
        lock.lock()?;
        let path = home.join("traffic-days.json");
        let existing: Vec<Row> = match fs::metadata(&path) {
            Ok(m) if m.len() < 16 * 1024 * 1024 => serde_json::from_reader(fs::File::open(&path)?)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e),
            _ => return Err(io::Error::other("流量记录过大")),
        };
        let cutoff = (day() - Duration::days(DAYS - 1)).to_string();
        let mut rows = BTreeMap::new();
        let expired = existing.iter().any(|r| r.key.day < cutoff);
        for r in existing {
            if r.key.day >= cutoff {
                rows.insert(r.key, r.usage);
            }
        }
        for (k, n) in &self.pending {
            if k.day >= cutoff {
                merge(&mut rows, k.clone(), n);
            }
        }
        let rows: Vec<_> = rows
            .into_iter()
            .map(|(key, usage)| Row { key, usage })
            .collect();
        if expired || !self.pending.is_empty() {
            let mut file = tempfile::NamedTempFile::new_in(home)?;
            serde_json::to_writer(&mut file, &rows)?;
            file.persist(path)?;
            self.pending.clear();
        }
        Ok(if want_rows { rows } else { vec![] })
    }
}
pub fn home(dir: &Path) {
    let mut l = LEDGER.lock().unwrap();
    if l.home.as_deref() != Some(dir) {
        l.active();
        if l.file(false).is_err() {
            return;
        }
        l.home = Some(dir.to_owned());
        l.network.clear();
        l.enabled = true;
    }
    static START: Once = Once::new();
    START.call_once(|| {
        crate::control::RT.spawn(async {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                let _ = tokio::task::spawn_blocking(flush).await;
            }
        });
    });
}
pub fn enabled(on: bool) {
    let mut l = LEDGER.lock().unwrap();
    if l.enabled != on {
        l.active();
        l.enabled = on;
    }
}
/// 现在记账用的网络（安卓：Wi-Fi / 移动网络 / 以太网 / 其他网络；还没拿到时为空）
pub fn current_network() -> String {
    LEDGER.lock().unwrap().network.clone()
}
pub fn network(label: String) {
    let mut l = LEDGER.lock().unwrap();
    if l.network != label {
        l.active();
        l.network = label;
    }
}
pub(super) fn closed(c: &Connection) {
    let mut l = LEDGER.lock().unwrap();
    if l.enabled {
        l.sample(c, &day().to_string());
    }
}
pub fn flush() {
    let mut l = LEDGER.lock().unwrap();
    l.active();
    if l.file(false).is_err() {
        crate::observe::log("warning", "保存历史流量失败");
    }
}
pub fn history() -> io::Result<Vec<Row>> {
    let mut l = LEDGER.lock().unwrap();
    l.active();
    l.file(true)
}

/// Stop the periodic flush from reopening a directory owned by a finished test.
#[cfg(test)]
pub(crate) fn detach_test_home(dir: &Path) {
    let mut ledger = LEDGER.lock().unwrap();
    assert_eq!(ledger.home.as_deref(), Some(dir));
    *ledger = Ledger::default();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_writers_merge_and_expire_rows() {
        let dir = tempfile::tempdir().unwrap();
        let writer = || Ledger {
            home: Some(dir.path().to_owned()),
            enabled: true,
            ..Default::default()
        };
        let mut first = writer();
        let mut second = writer();
        let key = Key {
            day: day().to_string(),
            app: "test.app".into(),
            node: "DIRECT".into(),
            ..Default::default()
        };
        let used = Usage {
            up: 12,
            down: 43,
            flows: 1,
        };
        first.pending.insert(key.clone(), used.clone());
        second.pending.insert(key, used);
        first.file(false).unwrap();
        second.file(false).unwrap();
        let rows = first.file(true).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].usage.up, rows[0].usage.down, rows[0].usage.flows),
            (24, 86, 2)
        );
        let mut expired = rows;
        expired[0].key.day = (day() - Duration::days(30)).to_string();
        serde_json::to_writer(
            fs::File::create(dir.path().join("traffic-days.json")).unwrap(),
            &expired,
        )
        .unwrap();
        assert!(second.file(true).unwrap().is_empty());
        assert_eq!(label("https://private.test/key"), "已隐藏");
    }
}
