//! 从收到的序号估计丢包率、连续丢包的长度和乱序的距离，不把乱序当成丢包。服务端按这几个数决定发多少校验包，
//! 所以判断要和 Go 参照实现（tracker.go）一致，数字都照搬。
use std::time::{Duration, Instant};

pub struct Tracker {
    start: Instant,
    pub last: Option<Instant>,
    /// 收到的最大序号，0 是还没有
    pub latest: u32,
    /// 到这个序号为止都已经算进统计
    retired: u32,
    /// `latest` 到达的时间，微秒
    pub stamp: u32,
    /// 累计收到的字节数
    pub arrived: u32,
    /// 最近 512 个序号有没有到
    seen: [u64; 8],
    /// 最近见过的乱序距离，慢慢变小
    pub reorder: u32,
    run_now: u32,
    // 这一个统计窗口里：到期的包、丢的包、丢了几段、最长的一段
    packets: u32,
    missed: u32,
    runs: u32,
    longest: u32,
    /// 平滑过的丢包率（千分比），还不知道时是 -1
    pub loss: i32,
    /// 平滑过的连续丢包长度
    pub run: u32,
    /// 连着多少个窗口没有丢包
    clean: u32,
    ever_lost: bool,
}

impl Tracker {
    pub fn new(now: Instant) -> Self {
        Self {
            start: now,
            last: None,
            latest: 0,
            retired: 0,
            stamp: 0,
            arrived: 0,
            seen: [0; 8],
            reorder: 0,
            run_now: 0,
            packets: 0,
            missed: 0,
            runs: 0,
            longest: 0,
            loss: -1,
            run: 0,
            clean: 0,
            ever_lost: false,
        }
    }

    fn slot(&mut self, serial: u32) -> (&mut u64, u64) {
        (
            &mut self.seen[(serial >> 6 & 7) as usize],
            1 << (serial & 63),
        )
    }
    fn mark(&mut self, serial: u32) {
        let (word, bit) = self.slot(serial);
        *word |= bit;
    }
    /// 清掉，返回原来到了没有
    fn clear(&mut self, serial: u32) -> bool {
        let (word, bit) = self.slot(serial);
        let was = *word & bit != 0;
        *word &= !bit;
        was
    }

    /// 收到一个包，`len` 是 DATAGRAM 的长度
    pub fn take(&mut self, serial: u32, len: usize, now: Instant) {
        if serial == 0 {
            return;
        }
        let silence = self
            .last
            .is_some_and(|last| now.duration_since(last) >= Duration::from_millis(350));
        self.last = Some(now);
        self.stamp = now.duration_since(self.start).as_micros() as u32;
        self.arrived = self.arrived.wrapping_add(len as u32 + 52); // QUIC、UDP、IPv4 的头，大约
        if self.latest == 0 {
            (self.latest, self.retired) = (serial, serial);
            self.mark(serial);
            return;
        }
        if serial <= self.latest {
            let distance = self.latest - serial;
            if (1..=255).contains(&distance) {
                self.reorder = self.reorder.max(distance);
                if serial > self.retired {
                    self.mark(serial);
                }
            }
            return;
        }
        // 断网或一下子跳了很多：不算成稳定的丢包
        if silence || serial - self.latest > 200 {
            for s in self.retired + 1..=self.latest {
                self.clear(s);
            }
            (self.latest, self.retired) = (serial, serial);
            self.run_now = 0;
            self.mark(serial);
            return;
        }
        for s in self.latest + 1..serial {
            self.clear(s);
        }
        self.mark(serial);
        self.latest = serial;
        // 落后得比乱序还远的才算丢了
        let lag = if self.reorder == 0 {
            16
        } else {
            (self.reorder * 2 + 12).clamp(16, 96)
        };
        if self.latest > lag && self.latest - lag > self.retired {
            self.retire(self.latest - lag);
        }
    }

    fn retire(&mut self, until: u32) {
        for s in self.retired + 1..=until {
            self.packets += 1;
            if !self.clear(s) {
                self.missed += 1;
                self.run_now += 1;
            } else if self.run_now > 0 {
                self.runs += 1;
                self.longest = self.longest.max(self.run_now);
                self.run_now = 0;
            }
        }
        self.retired = until;
        // 刚开始时，见到丢包就早点下结论；没见到则多等一会儿，免得把突发丢包的线路当成不丢包的
        let enough = match (self.loss < 0, self.missed > 0) {
            (true, true) => 32,
            (true, false) => 192,
            (false, _) => 128,
        };
        if self.packets < enough {
            return;
        }
        self.longest = self.longest.max(self.run_now);
        // 一个窗口里有 64 个以上连着丢，是断网，不是丢包率
        if self.longest <= 64 {
            self.window();
        }
        (self.packets, self.missed, self.runs, self.longest) = (0, 0, 0, 0);
    }

    /// 一个统计窗口结束
    fn window(&mut self) {
        let part = (1000 * self.missed / self.packets) as i32;
        let runs = self.runs + u32::from(self.run_now > 0);
        // 独立随机丢包时，平均每段的长度 ×（1 − 丢包率）总是 1；到了 2.2 倍才算突发丢包
        let run = if self.missed == 0 {
            0
        } else if runs > 0 && self.missed * (1000 - part as u32).max(200) >= runs * 2200 {
            self.longest
        } else {
            1
        };
        if part > 0 {
            self.ever_lost = true;
            self.clean = 0;
        } else {
            self.clean += 1;
        }
        if self.loss < 0 {
            (self.loss, self.run) = (part, run);
        } else if part == 0 && self.ever_lost && self.clean < 4 {
            if self.clean == 1 {
                // 突发丢包的线路上，两段之间常有一个窗口不丢
                self.loss = (3 * self.loss / 4).max(1);
                if self.run > 1 {
                    self.run = (self.run - 1).max(self.run * 3 / 4);
                }
            } else if self.loss >= 50 {
                // 连着两个窗口不丢：拥塞过去了
                self.loss /= 3;
                self.run /= 2;
            } else {
                self.loss = (2 * self.loss / 3).max(1);
                self.run = (self.run * 3 / 4).max(1);
            }
        } else {
            self.loss = (2 * self.loss + part) / 3;
            if part == 0 && self.clean >= 4 {
                (self.loss, self.run) = (0, 0);
                self.ever_lost = false;
            } else {
                self.run = (self.run * 3 / 4).max(run);
            }
        }
        self.reorder = self.reorder * 7 / 8;
    }
}
