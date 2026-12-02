//! ARC（Adaptive Replacement Cache，Megiddo & Modha 2003）：`dns.cache-algorithm: arc` 时应答缓存按它淘汰。
//! T1 放只用过一次的，T2 放用过两次以上的；B1 / B2 只记从 T1 / T2 淘汰出去的键（幽灵，不带值）。
//! 幽灵又被要回来：在 B1 说明「新近用过」那边留少了，T1 的目标大小 `p` 加大；在 B2 则减小。
use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
};

const T1: usize = 0;
const T2: usize = 1;
const B1: usize = 2;
const B2: usize = 3;

struct Slot<V> {
    list: usize,
    seq: u64,
    /// 幽灵没有值
    value: Option<V>,
}

pub(super) struct ArcCache<K, V> {
    capacity: usize,
    /// T1 的目标大小
    p: usize,
    next: u64,
    slots: HashMap<K, Slot<V>>,
    /// T1 / T2 / B1 / B2 四条队列：序号 → 键，序号最小的最久没用
    lists: [BTreeMap<u64, K>; 4],
}

impl<K: Eq + Hash + Clone, V> ArcCache<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            p: 0,
            next: 0,
            slots: HashMap::new(),
            lists: Default::default(),
        }
    }

    /// 带值的条目数（不含幽灵），不超过容量
    pub fn len(&self) -> usize {
        self.lists[T1].len() + self.lists[T2].len()
    }

    /// 命中：挪到 T2 最新的一端。幽灵不算命中
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let slot = self.slots.get_mut(key)?;
        slot.value.as_ref()?;
        if let Some(owned) = self.lists[slot.list].remove(&slot.seq) {
            self.next += 1;
            (slot.list, slot.seq) = (T2, self.next);
            self.lists[T2].insert(self.next, owned);
        }
        slot.value.as_mut()
    }

    /// 整条拿掉（过期的应答），不留幽灵
    pub fn remove(&mut self, key: &K) {
        if let Some(slot) = self.slots.remove(key) {
            self.lists[slot.list].remove(&slot.seq);
        }
    }

    pub fn insert(&mut self, key: K, value: V) {
        if self.capacity == 0 {
            return;
        }
        let (b1, b2) = (self.lists[B1].len(), self.lists[B2].len());
        let found = self.slots.get(&key).map(|slot| slot.list);
        match found {
            // 已在缓存里：换值，算一次命中
            Some(T1 | T2) => {
                if let Some(current) = self.get_mut(&key) {
                    *current = value;
                }
                return;
            }
            Some(B1) => {
                self.p = (self.p + (b2 / b1).max(1)).min(self.capacity);
                self.replace(false);
            }
            Some(_) => {
                self.p = self.p.saturating_sub((b1 / b2).max(1));
                self.replace(true);
            }
            None => {
                let (t1, total) = (self.lists[T1].len(), self.slots.len());
                if t1 + b1 >= self.capacity {
                    if t1 < self.capacity {
                        self.forget_oldest(B1);
                        self.replace(false);
                    } else {
                        self.forget_oldest(T1);
                    }
                } else if total >= self.capacity {
                    if total >= 2 * self.capacity {
                        self.forget_oldest(B2);
                    }
                    self.replace(false);
                }
            }
        }
        // 从幽灵里要回来的进 T2，没见过的进 T1
        self.remove(&key);
        let list = if found.is_some() { T2 } else { T1 };
        self.next += 1;
        self.lists[list].insert(self.next, key.clone());
        self.slots.insert(
            key,
            Slot {
                list,
                seq: self.next,
                value: Some(value),
            },
        );
    }

    pub fn clear(&mut self) {
        *self = Self::new(self.capacity);
    }

    /// 满了才腾位置：T1 超过目标（或恰好等于目标而这次是从 B2 要回来的）时把 T1 最旧的降成 B1 的幽灵，否则把 T2 最旧的降到 B2
    fn replace(&mut self, from_b2: bool) {
        if self.len() < self.capacity {
            return;
        }
        let t1 = self.lists[T1].len();
        let shrink_t1 = t1 > 0 && (t1 > self.p || from_b2 && t1 == self.p);
        let (from, to) = if shrink_t1 || self.lists[T2].is_empty() {
            (T1, B1)
        } else {
            (T2, B2)
        };
        if let Some((_, key)) = self.lists[from].pop_first() {
            self.next += 1;
            if let Some(slot) = self.slots.get_mut(&key) {
                *slot = Slot {
                    list: to,
                    seq: self.next,
                    value: None,
                };
            }
            self.lists[to].insert(self.next, key);
        }
    }

    fn forget_oldest(&mut self, list: usize) {
        if let Some((_, key)) = self.lists[list].pop_first() {
            self.slots.remove(&key);
        }
    }

    #[cfg(test)]
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.slots.values().filter_map(|slot| slot.value.as_ref())
    }

    #[cfg(test)]
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.slots
            .values_mut()
            .filter_map(|slot| slot.value.as_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(cache: &ArcCache<u32, u32>, list: usize) -> Vec<u32> {
        cache.lists[list].values().copied().collect()
    }

    #[test]
    fn a_second_use_promotes_from_t1_to_t2() {
        let mut cache = ArcCache::new(4);
        for key in 1..=3 {
            cache.insert(key, key * 10);
        }
        assert_eq!(keys(&cache, T1), [1, 2, 3]);
        assert_eq!(cache.get_mut(&2).copied(), Some(20));
        assert_eq!((keys(&cache, T1), keys(&cache, T2)), (vec![1, 3], vec![2]));
        // 再写同一个键也算命中，值换新
        cache.insert(1, 11);
        assert_eq!((keys(&cache, T1), keys(&cache, T2)), (vec![3], vec![2, 1]));
        assert_eq!(cache.get_mut(&1).copied(), Some(11));
        assert_eq!(cache.get_mut(&9), None);
    }

    #[test]
    fn a_ghost_hit_adapts_the_target_and_readmits_into_t2() {
        let mut cache = ArcCache::new(2);
        cache.insert(1, 1);
        cache.insert(2, 2);
        cache.get_mut(&1); // T1 [2]，T2 [1]
        cache.insert(3, 3); // T1 最旧的 2 降成 B1 的幽灵
        assert_eq!(
            (keys(&cache, T1), keys(&cache, T2), keys(&cache, B1)),
            (vec![3], vec![1], vec![2])
        );
        assert_eq!(cache.get_mut(&2), None, "幽灵不带值");
        assert_eq!(cache.p, 0);
        // 从 B1 要回来：目标加大，进 T2；这次轮到 T2 最旧的 1 降到 B2
        cache.insert(2, 22);
        assert_eq!(cache.p, 1);
        assert_eq!(
            (keys(&cache, T1), keys(&cache, T2), keys(&cache, B2)),
            (vec![3], vec![2], vec![1])
        );
        assert_eq!(cache.get_mut(&2).copied(), Some(22));
        // 从 B2 要回来：目标减小，进 T2；T1 超过目标，降的是 T1
        cache.insert(1, 111);
        assert_eq!(cache.p, 0);
        assert_eq!(
            (keys(&cache, T1), keys(&cache, T2), keys(&cache, B1)),
            (vec![], vec![2, 1], vec![3])
        );
    }

    #[test]
    fn residents_never_exceed_capacity_and_ghosts_stay_bounded() {
        const CAPACITY: usize = 8;
        let mut cache = ArcCache::new(CAPACITY);
        // 固定种子的伪随机访问：热键反复用，冷键只来一次，中间夹着删除
        let mut state = 0x9e37_79b9_u32;
        for step in 0..20_000u32 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let key = match state >> 28 {
                0..=7 => (state >> 8) % 6,
                8..=13 => (state >> 8) % 40,
                _ => 1000 + step,
            };
            if cache.get_mut(&key).is_none() {
                cache.insert(key, step);
            }
            if state & 0x3f == 0 {
                cache.remove(&((state >> 8) % 40));
            }
            assert!(cache.len() <= CAPACITY);
            assert!(cache.lists[T1].len() + cache.lists[B1].len() <= CAPACITY);
            assert!(cache.slots.len() <= 2 * CAPACITY);
            assert!(cache.p <= CAPACITY);
            assert_eq!(
                cache.slots.len(),
                cache.lists.iter().map(BTreeMap::len).sum::<usize>()
            );
        }
        // 反复用的热键留在缓存里（T2），没被一次性的冷键冲掉
        assert!((0..6).filter(|key| cache.get_mut(key).is_some()).count() >= 4);
        cache.clear();
        assert_eq!((cache.len(), cache.slots.len(), cache.p), (0, 0, 0));
        ArcCache::new(0).insert(1, 1);
    }
}
