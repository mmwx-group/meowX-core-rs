// Persist only fixed event categories. Subscription addresses and server errors may contain secrets.
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
};
#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    kind: String,
    count: u64,
    first: String,
    last: String,
}
#[derive(Default)]
struct Log {
    path: PathBuf,
    entries: Vec<Entry>,
}
static LOG: LazyLock<Mutex<Log>> = LazyLock::new(Default::default);
pub fn load(home: &Path) {
    let mut log = LOG.lock().unwrap();
    let path = home.join("client-failures.json");
    if log.path == path {
        return;
    }
    let entries = std::fs::metadata(&path)
        .ok()
        .filter(|m| m.len() <= 32768)
        .and_then(|_| std::fs::read(&path).ok())
        .and_then(|b| serde_json::from_slice::<Vec<Entry>>(&b).ok())
        .unwrap_or_default();
    *log = Log {
        path,
        entries: entries.into_iter().take(32).collect(),
    };
}
pub fn note(kind: &'static str) {
    let mut log = LOG.lock().unwrap();
    if log.path.as_os_str().is_empty() {
        return;
    }
    let stamp = crate::observe::now();
    let mut row = log
        .entries
        .iter()
        .position(|e| e.kind == kind)
        .map(|i| log.entries.remove(i))
        .unwrap_or_else(|| Entry {
            kind: kind.into(),
            count: 0,
            first: stamp.clone(),
            last: String::new(),
        });
    row.count = row.count.saturating_add(1);
    row.last = stamp;
    log.entries.insert(0, row);
    log.entries.truncate(32);
    let save = || -> io::Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(log.path.parent().unwrap())?;
        serde_json::to_writer(&mut temp, &log.entries)?;
        temp.persist(&log.path)?;
        Ok(())
    };
    if save().is_err() {
        crate::observe::log("warning", "无法保存故障记录")
    }
}
pub fn entries() -> serde_json::Value {
    serde_json::json!(LOG.lock().unwrap().entries)
}
