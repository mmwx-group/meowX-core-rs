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
/// 内核在跑的时候留着的标记文件。正常停止会删掉；进程被杀或崩溃时它留下来，下次启动据此记一条事件
const RUNNING: &str = "core-running";
pub fn home(path: &Path) {
    *HOME.write().unwrap() = Some(path.to_owned());
    // 每个进程只在第一次拿到目录时看一次：之后的标记是本进程自己留的
    static CHECKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !CHECKED.swap(true, std::sync::atomic::Ordering::SeqCst) && crashed_last_time(path) {
        record("上次运行未正常结束", "");
    }
}
/// 上次留下了运行标记（没走到正常停止）；看过即删
fn crashed_last_time(home: &Path) -> bool {
    let marker = home.join(RUNNING);
    marker.exists() && fs::remove_file(marker).is_ok()
}
/// 内核开始 / 停止运行时调用
pub fn running(on: bool) {
    let Some(home) = HOME.read().unwrap().clone() else {
        return;
    };
    let marker = home.join(RUNNING);
    let _ = if on { fs::write(marker, b"") } else { fs::remove_file(marker) };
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

#[cfg(test)]
mod running_marker_tests {
    use super::*;

    #[test]
    fn leftover_marker_means_last_run_did_not_stop_cleanly() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let previous = HOME.write().unwrap().replace(dir.path().to_owned());
        // 正常启停：不留标记
        running(true);
        assert!(dir.path().join(RUNNING).exists());
        running(false);
        assert!(!crashed_last_time(dir.path()));
        // 启动后进程被杀：标记留下，下次看到一次，随即清掉
        running(true);
        assert!(crashed_last_time(dir.path()));
        assert!(!crashed_last_time(dir.path()));
        *HOME.write().unwrap() = previous;
    }
}
