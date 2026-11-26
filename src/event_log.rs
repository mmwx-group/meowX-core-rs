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
    /// 一小时内同类同对象的事件合并成一条，这里是发生的次数（旧文件里没有这个字段，按 1 算）
    #[serde(default = "once")]
    count: u32,
}
fn once() -> u32 {
    1
}
/// 同类同对象的事件在这么久之内合并成一条并计数（同 meow-rs 的 logbook）。以前只合并同一秒内的：
/// url-test 抖动时「代理组自动切换」一条接一条，很快把「上次运行未正常结束」这类事件挤出 128 条的上限
const MERGE: i64 = 3600;
enum Job {
    Event { home: PathBuf, kind: &'static str, subject: String },
    /// 读之前等队列里的事件都写完
    Settle(std::sync::mpsc::SyncSender<()>),
}
/// 写盘在专门的线程里做。记录事件的调用方可能正在选路（代理组自动切换），以前在那里同步加文件锁、
/// 读整份 JSON、重写、改名；现在调用方只入队，队列满了就丢掉这一条。
static WRITER: LazyLock<std::sync::mpsc::SyncSender<Job>> = LazyLock::new(|| {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Job>(64);
    let _ = std::thread::Builder::new().name("meow-events".into()).spawn(move || {
        for job in rx {
            match job {
                Job::Event { home, kind, subject } => {
                    if append(&home, kind, &subject).is_err() {
                        crate::observe::log("warning", "保存本机事件失败");
                    }
                }
                Job::Settle(done) => {
                    let _ = done.send(());
                }
            }
        }
    });
    tx
});
fn settle() {
    let (done, wait) = std::sync::mpsc::sync_channel(1);
    if WRITER.send(Job::Settle(done)).is_ok() {
        let _ = wait.recv_timeout(std::time::Duration::from_secs(2));
    }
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
    let _ = WRITER.try_send(Job::Event { home, kind, subject: subject.to_owned() });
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
    let recent = rows
        .iter()
        .position(|e| e.kind == kind && e.subject == subject && now - e.at < MERGE);
    let event = match recent {
        Some(index) => {
            let mut event = rows.remove(index);
            event.count = event.count.max(1).saturating_add(1);
            event.at = now;
            event
        }
        None => Event { at: now, kind: kind.into(), subject, count: 1 },
    };
    rows.insert(0, event);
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
    settle();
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
    #[test]
    fn repeats_within_an_hour_merge_into_one_counted_row() {
        let home = tempfile::tempdir().unwrap();
        append(home.path(), "上次运行未正常结束", "").unwrap();
        for _ in 0..300 {
            append(home.path(), "代理组自动切换", "Auto").unwrap();
        }
        append(home.path(), "代理组自动切换", "Other").unwrap();
        let path = home.path().join("client-events.json");
        let rows = load(&path, OffsetDateTime::now_utc().unix_timestamp()).unwrap();
        // 300 次切换合并成一条，没有把更早的那条重要事件挤掉
        assert_eq!(rows.len(), 3);
        assert_eq!((rows[0].subject.as_str(), rows[0].count), ("Other", 1));
        assert_eq!((rows[1].subject.as_str(), rows[1].count), ("Auto", 300));
        assert_eq!(rows[2].kind, "上次运行未正常结束");
        // 旧文件没有 count 字段：按 1 读出
        std::fs::write(&path, format!(r#"[{{"at":{},"kind":"旧","subject":"x"}}]"#, rows[0].at)).unwrap();
        assert_eq!(load(&path, rows[0].at).unwrap()[0].count, 1);
    }
    /// record 只入队、不在调用方线程上写文件；entries 读之前会等队列写完
    #[test]
    fn record_is_queued_and_entries_sees_it() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let home = tempfile::tempdir().unwrap();
        let previous = HOME.write().unwrap().replace(home.path().to_owned());
        for _ in 0..5 {
            record("代理组自动切换", "Auto");
        }
        let rows = entries().unwrap();
        *HOME.write().unwrap() = previous;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].count, 5);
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
