use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{LazyLock, RwLock},
};
use time::OffsetDateTime;
static HOME: LazyLock<RwLock<Option<PathBuf>>> = LazyLock::new(Default::default);
const WEEK: i64 = 7 * 86400;
const LIMIT: usize = 128;
#[derive(Serialize, Deserialize)]
pub struct Event {
    at: i64,
    kind: String,
    subject: String,
}
pub fn home(path: &Path) {
    *HOME.write().unwrap() = Some(path.to_owned());
}
fn load(path: &Path, now: i64) -> io::Result<Vec<Event>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    if fs::metadata(path)?.len() > 256 * 1024 {
        return Err(io::Error::other("事件文件过大"));
    }
    let mut rows: Vec<Event> = serde_json::from_slice(&fs::read(path)?)?;
    rows.retain(|r| r.at >= now - WEEK);
    rows.truncate(LIMIT);
    Ok(rows)
}
fn label(raw: &str) -> String {
    if raw.contains("://") || raw.contains('@') || raw.contains('?') || raw.contains('/') {
        return "已隐藏名称".into();
    }
    raw.chars().filter(|c| !c.is_control()).take(80).collect()
}
pub fn record(kind: &'static str, subject: &str) {
    let Some(home) = HOME.read().unwrap().clone() else {
        return;
    };
    if append(&home, kind, subject).is_err() {
        crate::observe::log("warning", "保存本机事件失败");
    }
}
fn append(home: &Path, kind: &str, subject: &str) -> io::Result<()> {
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(home.join("client-events.lock"))?;
    lock.lock()?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let path = home.join("client-events.json");
    let mut rows = load(&path, now)?;
    let subject = label(subject);
    if rows
        .first()
        .is_some_and(|e| e.at == now && e.kind == kind && e.subject == subject)
    {
        return Ok(());
    }
    rows.insert(
        0,
        Event {
            at: now,
            kind: kind.into(),
            subject,
        },
    );
    rows.truncate(LIMIT);
    let mut file = tempfile::NamedTempFile::new_in(home)?;
    serde_json::to_writer(&mut file, &rows)?;
    file.persist(path)?;
    Ok(())
}
pub fn entries() -> io::Result<Vec<Event>> {
    let Some(home) = HOME.read().unwrap().clone() else {
        return Ok(vec![]);
    };
    load(
        &home.join("client-events.json"),
        OffsetDateTime::now_utc().unix_timestamp(),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn records_order_and_removes_sensitive_labels() {
        let home = tempfile::tempdir().unwrap();
        append(
            home.path(),
            "更新失败",
            "https://example.invalid/?key=secret",
        )
        .unwrap();
        append(home.path(), "恢复", "规则组").unwrap();
        let path = home.path().join("client-events.json");
        let rows = load(&path, OffsetDateTime::now_utc().unix_timestamp()).unwrap();
        assert_eq!(rows[0].kind, "恢复");
        assert_eq!(rows[1].subject, "已隐藏名称");
        assert!(load(&path, rows[0].at + WEEK + 1).unwrap().is_empty());
    }
}
