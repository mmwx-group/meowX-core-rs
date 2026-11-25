use quinn::congestion::{Controller, ControllerFactory, CubicConfig};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    collections::VecDeque,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// Published only after the server has accepted the authentication request.
#[derive(Default, Debug)]
pub struct Rate {
    target: AtomicU64,
    adjusted: AtomicU64,
    next_send: Mutex<Option<Instant>>,
}
impl Rate {
    pub fn negotiate(&self, up: u64, server: Option<&str>) {
        let Some(server) = server.and_then(|s| s.parse::<u64>().ok()) else {
            return;
        };
        let target = if server > 0 { server.min(up) } else { up };
        self.target.store(target, Relaxed);
        self.adjusted.store(target, Relaxed);
    }
    pub fn delay_until(&self) -> Option<Instant> {
        if self.adjusted.load(Relaxed) == 0 {
            return None;
        }
        self.next_send
            .lock()
            .unwrap()
            .filter(|t| *t > Instant::now())
    }
    pub fn sent(&self, bytes: usize) {
        let rate = self.adjusted.load(Relaxed);
        if rate == 0 {
            return;
        }
        let now = Instant::now();
        // A small burst absorbs scheduler jitter; sustained writes follow the negotiated byte rate.
        let capacity = Duration::from_secs_f64(4800.0 / rate as f64).min(Duration::from_millis(5));
        let mut next = self.next_send.lock().unwrap();
        let start = next.unwrap_or(now).max(now - capacity);
        *next = Some(start + Duration::from_secs_f64(bytes as f64 / rate as f64));
    }
}
impl ControllerFactory for Rate {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal {
            rate: self,
            fallback: Arc::new(CubicConfig::default()).build(now, mtu),
            mtu,
            origin: now,
            rtt: Duration::from_millis(100),
            samples: VecDeque::new(),
        })
    }
}
struct Brutal {
    rate: Arc<Rate>,
    fallback: Box<dyn Controller>,
    mtu: u16,
    origin: Instant,
    rtt: Duration,
    samples: VecDeque<(u64, u64, u64)>,
}
impl Brutal {
    fn sample(&mut self, now: Instant, ack: u64, lost: u64) {
        let target = self.rate.target.load(Relaxed);
        if target == 0 {
            return;
        }
        let sec = now.duration_since(self.origin).as_secs();
        while self.samples.front().is_some_and(|t| sec - t.0 >= 5) {
            self.samples.pop_front();
        }
        if self.samples.back().is_none_or(|t| t.0 != sec) {
            self.samples.push_back((sec, 0, 0));
        }
        let slot = self.samples.back_mut().unwrap();
        slot.1 += ack;
        slot.2 += lost;
        let (a, l) = self
            .samples
            .iter()
            .fold((0, 0), |(a, l), t| (a + t.1, l + t.2));
        let ratio = if a + l < 50 * u64::from(self.mtu) {
            1.0
        } else {
            (a as f64 / (a + l) as f64).max(0.8)
        };
        self.rate
            .adjusted
            .store((target as f64 / ratio) as u64, Relaxed);
    }
}
impl Controller for Brutal {
    fn on_sent(&mut self, n: Instant, b: u64, p: u64) {
        self.fallback.on_sent(n, b, p);
    }
    fn on_ack(&mut self, n: Instant, s: Instant, b: u64, l: bool, r: &RttEstimator) {
        self.fallback.on_ack(n, s, b, l, r);
        self.rtt = r.get();
        self.sample(n, b, 0);
    }
    fn on_end_acks(&mut self, n: Instant, b: u64, l: bool, p: Option<u64>) {
        self.fallback.on_end_acks(n, b, l, p);
    }
    fn on_congestion_event(&mut self, n: Instant, s: Instant, p: bool, b: u64) {
        self.fallback.on_congestion_event(n, s, p, b);
        self.sample(n, 0, b);
    }
    fn on_mtu_update(&mut self, v: u16) {
        self.mtu = v;
        self.fallback.on_mtu_update(v);
    }
    fn window(&self) -> u64 {
        let rate = self.rate.adjusted.load(Relaxed);
        if rate == 0 {
            return self.fallback.window();
        }
        ((2.0 * rate as f64 * self.rtt.as_secs_f64()) as u64).max(10 * u64::from(self.mtu))
    }
    fn initial_window(&self) -> u64 {
        self.fallback.initial_window()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: self.rate.clone(),
            fallback: self.fallback.clone_box(),
            mtu: self.mtu,
            origin: self.origin,
            rtt: self.rtt,
            samples: self.samples.clone(),
        })
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        Box::new(*self)
    }
}
