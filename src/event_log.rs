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
/// Detach the test sink and drain jobs that captured its path before removing it.
#[cfg(test)]
pub(crate) fn detach_test_home(dir: &Path) {
    let home = HOME.write().unwrap().take();
    assert_eq!(home.as_deref(), Some(dir));
    settle();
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
    raw.chars().filter(|c| !c.is_control()).take(120).collect()
}
pub fn record(kind: &'static str, subject: &str) {
    let Some(home) = HOME.read().unwrap().clone() else {
        return;
    };
    let _ = WRITER.try_send(Job::Event { home, kind, subject: subject.to_owned() });
}
const FAILURE: &str = "连接节点失败";
const BROKEN: &str = "连接中途断开";
/// 频繁的几类事件各自最多留这么多行（留新的），免得挤掉「上次运行未正常结束」这类事件（总共只留 128 条）
fn kind_cap(kind: &str) -> Option<usize> {
    match kind {
        FAILURE => Some(48),
        BROKEN => Some(32),
        "网络已切换" => Some(24),
        "隧道已启动" => Some(16),
        _ => None,
    }
}
/// 一小时里「连接节点失败」「连接中途断开」各自最多记这么多种不同的（节点, 协议, 阶段, 错误）；再来的按（阶段, 错误）合成「其它节点」一行，
/// 免得所有节点一起失败时把 128 条的上限挤满、冲掉别的事件
const FAILURE_KINDS_PER_HOUR: usize = 16;
/// 同一项失败这么多秒内只记一次：所有连接一起失败时每秒可能几十条，每条都要重写一次事件文件
const FAILURE_QUIET: i64 = 10;
/// （这一小时从何时算起, 每项最后一次记下的时间）
type Seen = (i64, std::collections::HashMap<String, i64>);
static FAILURE_KINDS: LazyLock<std::sync::Mutex<Seen>> = LazyLock::new(Default::default);
static BROKEN_KINDS: LazyLock<std::sync::Mutex<Seen>> = LazyLock::new(Default::default);

/// 错误的说明：常见的连接错误写中文并带上 os error 编号（如「连接被重置（os error 104）」），其余取错误原文的前 60 个字
pub fn describe_error(err: &io::Error) -> String {
    use io::ErrorKind::*;
    let zh = match err.kind() {
        ConnectionReset => Some("连接被重置"),
        ConnectionRefused => Some("连接被拒绝"),
        ConnectionAborted => Some("连接被中止"),
        TimedOut => Some("超时"),
        NetworkUnreachable => Some("网络不可达"),
        HostUnreachable => Some("主机不可达"),
        NetworkDown => Some("网络已断开"),
        NotConnected => Some("未连接"),
        BrokenPipe => Some("连接已断开（管道破裂）"),
        AddrNotAvailable => Some("本机地址不可用"),
        UnexpectedEof => Some("对方提前关闭连接"),
        _ => None,
    };
    match (zh, err.raw_os_error()) {
        (Some(zh), Some(code)) => format!("{zh}（os error {code}）"),
        (Some(zh), None) => zh.to_owned(),
        (None, _) => err.to_string().chars().take(60).collect(),
    }
}

/// 事件名称里不能有链接、账号这类东西（`label` 见到 / @ ? 就整条隐藏）：错误原文与节点名里的这几个字符换掉
fn plain(text: &str) -> String {
    text.split_whitespace()
        .filter(|w| !w.contains("://"))
        .collect::<Vec<_>>()
        .join(" ")
        .replace('/', "／")
        .replace(['@', '?'], "")
}

/// 连节点失败（应用的连接、测延迟）：节点名（协议）· 阶段 · 错误 · 当时的网络。同一项一小时内合并计数，
/// 计的是记下的次数（同一项 10 秒内只记一次），不是失败的连接数
pub fn connection_failed(node: &str, protocol: &str, stage: &str, err: &io::Error) {
    note(FAILURE, &FAILURE_KINDS, node, protocol, stage, err);
}

/// 已经收到过节点的数据、之后节点那头出错断开的连接：节点名（协议）· 节点那头 · 错误 · 当时的网络。
/// 节流与合并同「连接节点失败」
pub fn connection_broken(node: &str, protocol: &str, err: &io::Error) {
    note(BROKEN, &BROKEN_KINDS, node, protocol, "节点那头", err);
}

fn note(kind: &'static str, seen: &std::sync::Mutex<Seen>, node: &str, protocol: &str, stage: &str, err: &io::Error) {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let subject = failure_subject(&mut seen.lock().unwrap(), node, protocol, stage, err, now);
    if let Some(subject) = subject {
        if kind == FAILURE {
            crate::observe::push("meowPanelFirewallRecovery", serde_json::Value::Null);
        }
        // 网络放在节流之后才取：安卓上要经 JNI 问系统
        let network = network_now();
        let subject = if network.is_empty() { subject } else { format!("{subject} · {}", plain(&network)) };
        record(kind, &subject);
    }
}

/// 出站连接现在绑着的网络：安卓上是类型 · 网卡 · 网络编号（已断开 / 系统没验证能上网时注明），别处是记账用的网络名
fn network_now() -> String {
    #[cfg(target_os = "android")]
    {
        let detail = crate::android::network_detail();
        if !detail.is_empty() {
            return detail;
        }
    }
    crate::observe::ledger::current_network()
}

/// 该记的事件名称（不含网络）；`None`：同一项刚记过
fn failure_subject(seen: &mut Seen, node: &str, protocol: &str, stage: &str, err: &io::Error, now: i64) -> Option<String> {
    let error = describe_error(err);
    let mut subject = plain(&format!("{node}（{protocol}）· {stage} · {error}"));
    if now - seen.0 >= MERGE {
        *seen = (now, Default::default());
    }
    if !seen.1.contains_key(&subject) && seen.1.len() >= FAILURE_KINDS_PER_HOUR {
        subject = plain(&format!("其它节点 · {stage} · {error}"));
    }
    match seen.1.get(&subject) {
        Some(&last) if now - last < FAILURE_QUIET => None,
        _ => {
            seen.1.insert(subject.clone(), now);
            Some(subject)
        }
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
    if let Some(cap) = kind_cap(kind) {
        let mut kept = 0;
        rows.retain(|e| {
            if e.kind != kind {
                return true;
            }
            kept += 1;
            kept <= cap
        });
    }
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
    fn connection_failures_read_in_chinese_and_hide_nothing_needed() {
        // 安卓 / Linux 上 ECONNRESET 是 104（macOS 上是 54）
        let reset = io::Error::from_raw_os_error(libc::ECONNRESET);
        assert_eq!(describe_error(&reset), format!("连接被重置（os error {}）", libc::ECONNRESET));
        assert_eq!(describe_error(&io::Error::from(io::ErrorKind::UnexpectedEof)), "对方提前关闭连接");
        assert_eq!(describe_error(&io::Error::other("bad REALITY reply")), "bad REALITY reply");
        // 节点名里的 / @ ? 换掉，免得 label() 把整条藏起来；错误原文里的链接去掉
        let mut seen = Seen::default();
        let subject = failure_subject(&mut seen, "香港/01@x", "miu · tls", "建立连接",
            &io::Error::other("fetch https://a.invalid/x?k=1 failed"), 1_000).unwrap();
        assert_eq!(subject, "香港／01x（miu · tls）· 建立连接 · fetch failed");
        assert_eq!(label(&subject), subject);
        let full = format!("{subject} · Wi-Fi · wlan0 · #105 · 系统未验证可上网");
        assert_eq!(label(&full), full);
    }
    #[test]
    fn frequent_kinds_do_not_push_out_other_events() {
        let home = tempfile::tempdir().unwrap();
        append(home.path(), "上次运行未正常结束", "").unwrap();
        for i in 0..200 {
            append(home.path(), FAILURE, &format!("N{i}")).unwrap();
            append(home.path(), BROKEN, &format!("B{i}")).unwrap();
            append(home.path(), "网络已切换", &format!("Wi-Fi · wlan0 · #{i}")).unwrap();
        }
        let path = home.path().join("client-events.json");
        let rows = load(&path, OffsetDateTime::now_utc().unix_timestamp()).unwrap();
        let count = |kind: &str| rows.iter().filter(|e| e.kind == kind).count();
        assert_eq!((count(FAILURE), count(BROKEN), count("网络已切换")), (48, 32, 24));
        assert_eq!(rows[0].subject, "Wi-Fi · wlan0 · #199");
        assert_eq!(rows.last().unwrap().kind, "上次运行未正常结束");
    }
    #[test]
    fn failure_storms_stay_small() {
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        let mut seen = Seen::default();
        // 同一项 10 秒内只记一次
        assert!(failure_subject(&mut seen, "A", "vless", "建立连接", &reset, 1_000).is_some());
        assert!(failure_subject(&mut seen, "A", "vless", "建立连接", &reset, 1_009).is_none());
        assert!(failure_subject(&mut seen, "A", "vless", "建立连接", &reset, 1_010).is_some());
        // 一小时里不同的项最多 16 种，再来的合成「其它节点」
        for i in 1..FAILURE_KINDS_PER_HOUR {
            assert!(failure_subject(&mut seen, &format!("N{i}"), "vless", "建立连接", &reset, 1_020).is_some());
        }
        let other = failure_subject(&mut seen, "N99", "vless", "建立连接", &reset, 1_020).unwrap();
        assert_eq!(other, "其它节点 · 建立连接 · 连接被重置");
        assert!(failure_subject(&mut seen, "N100", "vless", "建立连接", &reset, 1_021).is_none());
        // 过了一小时重新计
        let again = failure_subject(&mut seen, "N99", "vless", "建立连接", &reset, 1_000 + MERGE).unwrap();
        assert!(again.starts_with("N99（vless）"));
    }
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
