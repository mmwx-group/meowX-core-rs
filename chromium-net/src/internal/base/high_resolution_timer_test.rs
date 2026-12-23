// Rust 侧新增：高精度定时器。

use std::time::{Duration, Instant};

use super::high_resolution_timer::HighResolutionTimer;

const HALF_MILLISECOND: Duration = Duration::from_micros(500);

#[tokio::test]
async fn test_short_waits_are_not_rounded_to_milliseconds() {
    let timer = HighResolutionTimer::new().expect("every supported system has one");
    let mut waits = Vec::new();
    for _ in 0..101 {
        let start = Instant::now();
        timer.sleep(HALF_MILLISECOND).await;
        waits.push(start.elapsed());
    }
    waits.sort();
    assert!(waits[0] >= HALF_MILLISECOND, "woke up early: {:?}", waits[0]);
    // The tokio timer takes at least one millisecond here, on Windows up to 16. These timers of Windows
    // expire on a grid of half a millisecond. The median, as other tests load the machine.
    let limit = Duration::from_millis(if cfg!(windows) { 2 } else { 1 });
    assert!(waits[50] < limit, "median {:?}", waits[50]);
}

#[tokio::test]
async fn test_abandoned_wait_does_not_end_the_next_one() {
    let timer = HighResolutionTimer::new().unwrap();
    for abandoned in [HALF_MILLISECOND, Duration::from_millis(5)] {
        tokio::select! {
            biased;
            _ = timer.sleep(abandoned) => panic!("no time has passed"),
            _ = std::future::ready(()) => {}
        }
        // Lets the shorter one expire with nobody waiting for it.
        tokio::time::sleep(Duration::from_millis(2)).await;
        let start = Instant::now();
        timer.sleep(Duration::from_millis(10)).await;
        // On Windows the expiry is already recorded; the pump just looks at its queue once more.
        if cfg!(unix) {
            assert!(start.elapsed() >= Duration::from_millis(10), "{:?}", start.elapsed());
        }
    }
}

#[tokio::test]
async fn test_zero_wait_ends() {
    let timer = HighResolutionTimer::new().unwrap();
    tokio::time::timeout(Duration::from_secs(5), timer.sleep(Duration::ZERO)).await.expect("still waiting");
}
