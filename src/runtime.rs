use std::{
    num::NonZeroUsize,
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

/// 低内存档（1 GB 的电视盒子）：工作线程、管道缓冲与 UDP 排队预算都减小。宿主在 `initClash` 里给，之后不改
static LOW_MEMORY: AtomicBool = AtomicBool::new(false);
pub(crate) fn set_low_memory(on: bool) {
    LOW_MEMORY.store(on, Ordering::Relaxed);
}
pub(crate) fn low_memory() -> bool {
    LOW_MEMORY.load(Ordering::Relaxed)
}

pub(crate) fn worker_threads(limit: usize) -> usize {
    worker_count(thread::available_parallelism().ok(), limit)
}

fn worker_count(available: Option<NonZeroUsize>, limit: usize) -> usize {
    available.map_or(2, |count| count.get().min(limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_cpu_uses_one_worker_and_multicore_keeps_each_limit() {
        for (available, limit, expected) in [
            (0, 2, 2),
            (0, 4, 2),
            (1, 2, 1),
            (1, 4, 1),
            (2, 2, 2),
            (2, 4, 2),
            (3, 4, 3),
            (8, 2, 2),
            (8, 4, 4),
        ] {
            assert_eq!(worker_count(NonZeroUsize::new(available), limit), expected);
        }
    }
}
