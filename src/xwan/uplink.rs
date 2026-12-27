//! 上行的拥塞控制：上传照 BBR 或 Brutal 来，但接收报告不能被它卡住——服务端靠报告决定下载怎么发。
//! 所以窗口至少放得下 [`RATE`] 那么多；很久没有回音（多半是断网）时，仍按这个速率继续发，线路一恢复服务端就知道。
use crate::hysteria2::brutal::Rate;
use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};

/// 报告最多用这么多，字节 / 秒（600 kbit/s）
pub const RATE: u64 = 75_000;
/// 晚了可以补发的最多这么久
const CATCH_UP: Duration = Duration::from_millis(5);

pub struct Uplink(pub Arc<Rate>);

impl ControllerFactory for Uplink {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        let bbr = Arc::new(BbrConfig::default()).build(now, mtu);
        Box::new(Floor {
            inner: self.0.clone().controller(bbr, now, mtu),
            rtt: Duration::from_millis(100),
            acked: now,
            next: now,
        })
    }
}

struct Floor {
    inner: Box<dyn Controller>,
    rtt: Duration,
    acked: Instant,
    /// 按 [`RATE`] 发，下一个包的时间
    next: Instant,
}

impl Controller for Floor {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        let spacing = Duration::from_nanos((bytes + 28) * 1_000_000_000 / RATE);
        // 上传快的时候不能一直累加上去
        self.next = (self.next.max(now - CATCH_UP) + spacing).min(now + 20 * CATCH_UP);
        self.inner.on_sent(now, bytes, last);
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        self.acked = now;
        self.inner.on_ack(now, sent, bytes, limited, rtt);
    }
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, limited: bool, largest: Option<u64>) {
        self.inner.on_end_acks(now, in_flight, limited, largest);
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        self.inner.on_congestion_event(now, sent, persistent, lost);
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.inner.on_mtu_update(mtu);
    }
    fn window(&self) -> u64 {
        let now = Instant::now();
        if now >= self.next
            && now.duration_since(self.acked) > self.rtt + Duration::from_millis(250)
        {
            return u64::MAX;
        }
        let floor = RATE * (2 * self.rtt + Duration::from_millis(100)).as_millis() as u64 / 1000;
        self.inner.window().max(floor)
    }
    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            ..*self
        })
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
