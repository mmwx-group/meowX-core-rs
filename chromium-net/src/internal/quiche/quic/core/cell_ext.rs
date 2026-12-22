// Rust 侧新增（Go 没有对应文件）：字段改用 Cell 之后，`x += n`、`x -= n`、`x++` 的写法。

use std::cell::Cell;
use std::ops::{Add, Sub};

pub(crate) trait CellExt<T> {
    /// x += n
    fn add(&self, n: T);
    /// x -= n
    fn sub(&self, n: T);
}

impl<T: Copy + Add<Output = T> + Sub<Output = T>> CellExt<T> for Cell<T> {
    fn add(&self, n: T) {
        self.set(self.get() + n);
    }
    fn sub(&self, n: T) {
        self.set(self.get() - n);
    }
}
