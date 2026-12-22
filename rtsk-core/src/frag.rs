//! Bounded out-of-order fragment assembly.
use crate::{consts::*, id::*, record::*, wire::Msg};
use std::collections::{BTreeMap, VecDeque};
#[derive(Default)]
pub struct Assemblies {
    open: BTreeMap<(Id, Id), Assembly>,
    recent: BTreeMap<Id, VecDeque<(Id, u64)>>,
}
struct Assembly {
    data: Vec<u8>,
    seen: Vec<u8>,
    left: usize,
    last: u64,
}
impl Assemblies {
    pub fn bytes(&self) -> usize {
        self.open
            .values()
            .map(|v| v.data.len() + v.seen.len())
            .sum()
    }
    pub fn clear(&mut self, a: Id) {
        self.recent.remove(&a);
        self.open.retain(|(p, _), _| *p != a)
    }
    pub(crate) fn discard(&mut self, sender: Id, hash: Id) {
        self.open.remove(&(sender, hash));
    }
    pub(crate) fn delivered(&mut self, sender: Id, hash: Id, now: u64) {
        self.discard(sender, hash);
        let recent = self.recent.entry(sender).or_default();
        recent.retain(|(h, _)| *h != hash);
        if recent.len() == CWND_MAX {
            recent.pop_front();
        }
        recent.push_back((hash, now));
    }
    pub(crate) fn seen(&self, sender: Id, hash: Id, now: u64) -> bool {
        self.recent.get(&sender).is_some_and(|q| {
            q.iter()
                .rev()
                .any(|&(h, t)| h == hash && now.saturating_sub(t) < REASSEMBLY_TIMEOUT)
        })
    }
    pub fn expire(&mut self, now: u64) {
        self.recent.retain(|_, q| {
            while q
                .front()
                .is_some_and(|&(_, t)| now.saturating_sub(t) >= REASSEMBLY_TIMEOUT)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
        self.open
            .retain(|_, v| now.saturating_sub(v.last) < REASSEMBLY_TIMEOUT)
    }
    pub(crate) fn blocked(&self, sender: Id, hash: Id) -> bool {
        !self.open.contains_key(&(sender, hash))
            && self
                .open
                .range((sender, [0; 16])..=(sender, [255; 16]))
                .count()
                >= REASSEMBLY_PER_PEER
    }
    pub fn push(&mut self, sender: Id, now: u64, m: &Msg) -> Check<Option<Vec<u8>>> {
        let Msg::Frag(_, h, n, off, chunk) = m else {
            return Err(Reason::Format);
        };
        let key = (sender, *h);
        let n = *n as usize;
        let off = *off as usize;
        if n > MAX_RECORD || off >= n || chunk.len() > n - off {
            return Err(Reason::Format);
        }
        if !self.open.contains_key(&key) {
            if self.blocked(sender, *h) || self.bytes() + n + n.div_ceil(8) > REASSEMBLY_MAX {
                return Err(Reason::Reassembly);
            }
            self.open.insert(
                key,
                Assembly {
                    data: vec![0; n],
                    seen: vec![0; n.div_ceil(8)],
                    left: n,
                    last: now,
                },
            );
        }
        let a = self.open.get_mut(&key).unwrap();
        if a.data.len() != n {
            return Err(Reason::Format);
        }
        for (i, b) in (off..).zip(chunk) {
            if a.seen[i / 8] & (1 << (i % 8)) == 0 {
                a.left -= 1;
                a.seen[i / 8] |= 1 << (i % 8);
                a.data[i] = *b;
                a.last = now
            } else if *b != a.data[i] {
                return Err(Reason::Format);
            }
        }
        if a.left > 0 {
            return Ok(None);
        }
        let data = self.open.remove(&key).unwrap().data;
        if hash(&data) != *h {
            return Err(Reason::Format);
        }
        Ok(Some(data))
    }
}
#[test]
fn fragments() {
    let mut f = Assemblies::default();
    let h = hash(b"abc");
    let m = |i, b| Msg::Frag(1, h, 3, i, b);
    assert_eq!(f.push(h, 0, &m(1, b"bc".to_vec())), Ok(None));
    assert_eq!(
        f.push(h, 1, &m(0, b"ab".to_vec())),
        Ok(Some(b"abc".to_vec()))
    );
    assert_eq!(f.push(h, 2, &m(0, b"bad".to_vec())), Err(Reason::Format));
}
#[test]
fn bounded_delivery_history() {
    let mut f = Assemblies::default();
    let a = [1; 16];
    for i in 0..=CWND_MAX {
        f.delivered(a, hash(&i.to_be_bytes()), 0);
    }
    let h = hash(&1usize.to_be_bytes());
    f.delivered(a, h, 1);
    assert_eq!(f.recent[&a].len(), CWND_MAX);
    assert!(!f.seen(a, hash(&0usize.to_be_bytes()), 1));
    assert!(!f.seen([2; 16], h, 1));
    f.expire(REASSEMBLY_TIMEOUT);
    assert_eq!(f.recent[&a].len(), 1);
    assert!(f.seen(a, h, REASSEMBLY_TIMEOUT));
    assert!(!f.seen(a, h, REASSEMBLY_TIMEOUT + 1));
    f.clear(a);
    assert!(f.recent.is_empty());
}
