//! Bounded out-of-order fragment assembly.
use crate::{consts::*, id::*, record::*, wire::Msg};
use std::collections::BTreeMap;
#[derive(Default)]
pub struct Assemblies(BTreeMap<(Id, Id), Assembly>);
struct Assembly {
    data: Vec<u8>,
    seen: Vec<u8>,
    left: usize,
    last: u64,
}
impl Assemblies {
    pub fn bytes(&self) -> usize {
        self.0.values().map(|v| v.data.len() + v.seen.len()).sum()
    }
    pub fn clear(&mut self, a: Id) {
        self.0.retain(|(p, _), _| *p != a)
    }
    pub(crate) fn discard(&mut self, sender: Id, hash: Id) {
        self.0.remove(&(sender, hash));
    }
    pub fn expire(&mut self, now: u64) {
        self.0
            .retain(|_, v| now.saturating_sub(v.last) < REASSEMBLY_TIMEOUT)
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
        if !self.0.contains_key(&key) {
            if self.0.keys().filter(|(a, _)| *a == sender).count() >= REASSEMBLY_PER_PEER
                || self.bytes() + n + n.div_ceil(8) > REASSEMBLY_MAX
            {
                return Err(Reason::Reassembly);
            }
            self.0.insert(
                key,
                Assembly {
                    data: vec![0; n],
                    seen: vec![0; n.div_ceil(8)],
                    left: n,
                    last: now,
                },
            );
        }
        let a = self.0.get_mut(&key).unwrap();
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
        let data = self.0.remove(&key).unwrap().data;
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
