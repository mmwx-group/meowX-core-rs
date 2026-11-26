use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
const WINDOW: Duration = Duration::from_secs(120);
#[derive(Default)]
pub struct Evidence {
    recent: HashMap<(String, String), Instant>,
    pending: HashMap<(String, String), Instant>,
    last_probe: Option<Instant>,
}
impl Evidence {
    pub fn report(&mut self, node: &str, site: &str, ok: bool) {
        let key = (node.to_owned(), site.to_owned());
        if ok {
            self.recent.remove(&key);
            self.pending.remove(&key);
            return;
        }
        let now = Instant::now();
        if self.pending.len() >= 256 {
            self.pending.retain(|_, t| now - *t < WINDOW);
        }
        if self.pending.len() < 256 {
            self.pending.insert(key, now);
        }
    }
    pub fn due(&mut self, now: Instant) -> Option<String> {
        self.pending.retain(|_, t| now - *t < WINDOW);
        if self
            .last_probe
            .is_some_and(|t| now - t < Duration::from_secs(10))
        {
            return None;
        }
        let node = self.pending.keys().next()?.0.clone();
        self.last_probe = Some(now);
        Some(node)
    }
    pub fn confirm(&mut self, node: &str) -> usize {
        let now = Instant::now();
        self.recent.retain(|_, t| now - *t < WINDOW);
        self.pending.retain(|(n, s), at| {
            if n != node {
                return true;
            }
            if now - *at < WINDOW && self.recent.len() < 2048 {
                self.recent.insert((n.clone(), s.clone()), *at);
            }
            false
        });
        self.recent.keys().filter(|(n, _)| n == node).count()
    }
    pub fn avoids(&self, node: &str, site: &str) -> bool {
        self.recent
            .get(&(node.to_owned(), site.to_owned()))
            .is_some_and(|t| t.elapsed() < WINDOW)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_corroborated_failures_affect_choices() {
        let mut e = Evidence::default();
        e.report("A", "one.test", false);
        assert!(!e.avoids("A", "one.test"));
        assert_eq!(e.confirm("A"), 1);
        assert!(e.avoids("A", "one.test"));
        assert!(!e.avoids("A", "two.test"));
        e.report("A", "two.test", false);
        assert_eq!(e.confirm("A"), 2);
        e.report("A", "one.test", true);
        assert!(!e.avoids("A", "one.test"));
    }
}
