//! Simulator event queue: one bucket per millisecond.
//!
//! Order is "time, sequence number". The number grows with every push, so
//! inside a bucket events are almost always appended at the end; events
//! returned to the queue with an old number are put back in place. Buckets are
//! cheaper than a binary heap: in a heap each operation moves large elements
//! through ~17 levels, and there are hundreds of thousands of publications

use std::collections::{BTreeMap, VecDeque};

use crate::Time;

pub(crate) struct Queue<T> {
    buckets: BTreeMap<Time, VecDeque<(u64, T)>>,
    len: usize,
}

impl<T> Queue<T> {
    pub fn new() -> Queue<T> {
        Queue {
            buckets: BTreeMap::new(),
            len: 0,
        }
    }

    pub fn push(&mut self, at: Time, seq: u64, item: T) {
        let b = self.buckets.entry(at).or_default();
        if b.back().is_none_or(|(s, _)| *s < seq) {
            b.push_back((seq, item));
        } else {
            let i = b.partition_point(|(s, _)| *s < seq);
            b.insert(i, (seq, item));
        }
        self.len += 1;
    }

    /// Time of the first event.
    pub fn peek_time(&self) -> Option<Time> {
        self.buckets.first_key_value().map(|(t, _)| *t)
    }

    pub fn pop(&mut self) -> Option<(Time, u64, T)> {
        let mut e = self.buckets.first_entry()?;
        let at = *e.key();
        let (seq, item) = e.get_mut().pop_front().expect("no empty buckets");
        if e.get().is_empty() {
            e.remove();
        }
        self.len -= 1;
        Some((at, seq, item))
    }
}
