use super::*;

#[test]
fn test_lru_cache_order_and_iterators() {
    if LRUCache::<i32, i32>::new(0).put(0, 0).is_some() {
        panic!("inserted into a disabled cache");
    }
    let mut c = LRUCache::<i32, &str>::new(3);
    let (a, b, z) = (c.put(1, "a"), c.put(2, "b"), c.put(3, "c"));
    if a.is_none() || b.is_none() || z.is_none() {
        panic!("Put did not return an iterator");
    }
    if c.peek(&1) != a
        || c.begin() != z
        || c.next(z.unwrap()) != b
        || c.next(b.unwrap()) != a
        || c.next(a.unwrap()).is_some()
    {
        panic!("Peek changed iteration order");
    }
    if c.get(&1) != a || c.begin() != a || c.next(a.unwrap()) != z {
        panic!("Get did not move the existing entry");
    }
    c.put(3, "replacement");
    if c.size() != 3
        || *c.value(c.begin().unwrap()) != "replacement"
        || c.next(c.begin().unwrap()) != a
    {
        panic!("replacement changed cache size or lost a neighbor");
    }
    c.put(4, "d");
    if c.get(&2).is_some() || c.size() != 3 {
        panic!("did not evict the oldest item");
    }
    let mut it = c.begin();
    while let Some(entry) = it {
        let next = c.next(entry);
        it = c.erase(entry);
        if it != next {
            panic!("Erase did not return the next iterator");
        }
    }
    if !c.empty() || c.begin().is_some() {
        panic!("iteration did not remove every item");
    }
    c.put(9, "i");
    c.clear();
    if c.get(&9).is_some() || !c.empty() || c.size() != 0 {
        panic!("Clear retained an entry");
    }
}

// The Go version reaches the key and the value through the entry pointer.
// Here they are read through the cache, which this checks.
#[test]
fn test_lru_cache_key_and_value_access() {
    let mut c = LRUCache::<&str, Vec<i32>>::new(2);
    let a = c.put("a", vec![1]).unwrap();
    let b = c.put("b", vec![2]).unwrap();
    c.value_mut(a).push(10);
    if *c.key(a) != "a" || *c.value(a) != [1, 10] || *c.key(b) != "b" || *c.value(b) != [2] {
        panic!("key or value changed");
    }
    // A mutation does not change the order.
    if c.begin() != Some(b) || c.next(b) != Some(a) {
        panic!("value_mut moved the entry");
    }
    // The least recently used entry is evicted first.
    let d = c.put("d", vec![3]).unwrap();
    if c.peek(&"a").is_some() || c.peek(&"b") != Some(b) || c.begin() != Some(d) {
        panic!("eviction order");
    }
    if *c.value(b) != [2] || *c.value(d) != [3] || c.size() != 2 {
        panic!("eviction changed a remaining entry");
    }
}
