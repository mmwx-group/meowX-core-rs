//! 内核自己的堆占用：整个 App（Flutter 界面 + GPU）与内核在同一个进程里，读 /proc/self/status 的常驻内存
//! 会把界面一起算进去（实测 500MB+，而 Go 内核报的只是它自己的堆）。这里在系统分配器外包一层计数，
//! 每次分配 / 释放一次原子加减
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

static IN_USE: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn grew(n: usize) {
    let _now = IN_USE.fetch_add(n, Relaxed) + n;
    #[cfg(test)]
    PEAK.fetch_max(_now, Relaxed);
}

pub struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        IN_USE.fetch_sub(layout.size(), Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            grew(new_size);
            IN_USE.fetch_sub(layout.size(), Relaxed);
        }
        p
    }
}

/// 内核当前在用的堆字节数
pub fn in_use() -> u64 {
    IN_USE.load(Relaxed) as u64
}

/// 测试用：把峰值重置为当前值，返回之前的峰值
#[cfg(test)]
pub fn reset_peak() -> u64 {
    PEAK.swap(IN_USE.load(Relaxed), Relaxed) as u64
}
#[cfg(test)]
pub fn peak() -> u64 {
    PEAK.load(Relaxed) as u64
}
