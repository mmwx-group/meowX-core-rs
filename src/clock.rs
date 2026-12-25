//! 内核用的「现在」。老电视盒子断电后时间会归零，证书校验、VMess、SS-2022、REALITY、主控 RPC 全会失败。
//! 宿主给一个下限（安装包的构建时间）：系统时间早于它就一定是错的，这时从 HTTP 应答的 `Date` 头取一个大致的时间顶着用，
//! 按开机时长往前走；系统自己校好时之后自动改回用系统时间。没设过下限的宿主（手机、桌面）行为不变。
//! `Date` 头没有认证，只能把时间拨到下限之后，不会让早已过期的证书重新有效。
use serde_json::{json, Value};
use std::{
    io,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_rustls::rustls::{pki_types::UnixTime, time_provider::TimeProvider};

struct Anchor {
    floor: SystemTime,
    date: SystemTime,
    at: Duration,
}
static ANCHOR: Mutex<Option<Anchor>> = Mutex::new(None);

/// 开机以来的时长，待机也算在内（安卓的 `Instant` 待机时不走）
fn uptime() -> Duration {
    #[cfg(unix)]
    {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(CLOCK, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    }
    #[cfg(not(unix))]
    {
        static START: std::sync::LazyLock<std::time::Instant> = std::sync::LazyLock::new(std::time::Instant::now);
        START.elapsed()
    }
}

fn at(system: SystemTime, uptime: Duration, anchor: &Option<Anchor>) -> SystemTime {
    match anchor {
        Some(a) if system < a.floor => a.date + uptime.saturating_sub(a.at),
        _ => system,
    }
}

pub fn now() -> SystemTime {
    at(SystemTime::now(), uptime(), &ANCHOR.lock().unwrap())
}

pub fn unix() -> UnixTime {
    UnixTime::since_unix_epoch(now().duration_since(UNIX_EPOCH).unwrap_or_default())
}

/// 给 rustls 校验证书有效期用
#[derive(Debug)]
pub struct Clock;
impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(unix())
    }
}

/// 动作 `meowClock`：`{floor: 秒, urls: [明文地址]}` → `{now: 秒, corrected}`；系统时间没问题就什么都不做
pub async fn sync(arg: &Value) -> io::Result<Value> {
    let floor = UNIX_EPOCH + Duration::from_secs(arg["floor"].as_u64().unwrap_or(0));
    let reply = |corrected: bool| {
        json!({"now": now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(), "corrected": corrected})
    };
    if SystemTime::now() >= floor {
        *ANCHOR.lock().unwrap() = None;
        return Ok(reply(false));
    }
    for url in arg["urls"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        let Ok(url) = url::Url::parse(url) else { continue };
        let answer = crate::firewall::request_full(&url, http::Method::GET, &[("user-agent", "MeowX")], vec![], false, 0,
            Duration::from_secs(6)).await;
        let date = answer.ok().and_then(|(_, headers, _)| date(headers.get(http::header::DATE)?.to_str().ok()?));
        if let Some(date) = date.filter(|d| *d >= floor) {
            *ANCHOR.lock().unwrap() = Some(Anchor { floor, date, at: uptime() });
            crate::observe::log("info", "[时钟] 系统时间不对，暂用服务器给的时间");
            return Ok(reply(true));
        }
    }
    Err(io::Error::other("系统时间不对，也没能从网络取到时间"))
}

fn date(text: &str) -> Option<SystemTime> {
    let t = chrono::DateTime::parse_from_rfc2822(text).ok()?.timestamp();
    Some(UNIX_EPOCH + Duration::from_secs(u64::try_from(t).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_runs_on_uptime_until_the_system_clock_recovers() {
        let s = |n| UNIX_EPOCH + Duration::from_secs(n);
        let up = Duration::from_secs;
        assert_eq!(at(s(5), up(9), &None), s(5));
        let anchor = Some(Anchor { floor: s(1000), date: s(2000), at: up(10) });
        assert_eq!(at(s(5), up(70), &anchor), s(2060));
        assert_eq!(at(s(999), up(70), &anchor), s(2060));
        assert_eq!(at(s(3000), up(70), &anchor), s(3000));
        assert_eq!(date("Fri, 25 Dec 2026 17:07:26 GMT"), Some(s(1798218446)));
        assert_eq!(date("not a date"), None);
    }
}
