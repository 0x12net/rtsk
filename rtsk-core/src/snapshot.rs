//! Portable state without transport state or private keys.
use crate::{consts::*, db::Db, id::*, record::*};
const HEADER: &[u8] = b"RTSKSNAP\x01";
impl Db {
    pub fn snapshot(&self) -> Vec<u8> {
        let mut b = HEADER.to_vec();
        b.extend((self.marks.len() as u32).to_be_bytes());
        for (a, w) in &self.marks {
            b.extend(a);
            b.extend(w.to_be_bytes())
        }
        b.extend((1 + self.records.len() as u32).to_be_bytes());
        let mut list: Vec<_> = self.records.values().collect();
        list.sort_by_key(|r| (r.author, r.seq));
        for r in std::iter::once(&self.signed).chain(list) {
            b.extend((r.raw.len() as u32).to_be_bytes());
            b.extend(&*r.raw);
            if r.author == self.own {
                b.extend(self.shadow.get(&r.path).copied().unwrap_or(0).to_be_bytes())
            }
        }
        b.extend((self.applied.len() as u32).to_be_bytes());
        for ((a, p), s) in &self.applied {
            b.extend(a);
            b.extend((p.len() as u16).to_be_bytes());
            b.extend(p.as_bytes());
            b.extend(s.to_be_bytes())
        }
        b.extend(blake3::hash(&b).as_bytes());
        b
    }
    pub fn restore(own: Id, b: &[u8], roots: &[String]) -> Check<Self> {
        let (body, sum) = b
            .split_at_checked(b.len().saturating_sub(32))
            .ok_or("format")?;
        if blake3::hash(body).as_bytes() != sum {
            return Err("checksum");
        }
        let mut r = Reader(body.strip_prefix(HEADER).ok_or("format")?);
        let n = r.int()?;
        if n > 258 {
            return Err("format");
        }
        let mut marks = std::collections::BTreeMap::new();
        for _ in 0..n {
            marks.insert(r.array()?, r.long()?);
        }
        let count = r.int()?;
        if count == 0 || count as usize > 1 + 250 * (QUOTA_TOPICS + RESERVE_TOPICS) {
            return Err("format");
        }
        let n = r.int()?;
        let mut d = Self::new(own, r.take(n as usize)?, roots)?;
        for (a, w) in marks {
            if d.members.contains_key(&a) && d.active()
                || d.manifest
                    .root_keys
                    .iter()
                    .any(|s| unhex(s).is_ok_and(|k| id(&k) == a))
            {
                d.marks.insert(a, w);
            }
        }
        for _ in 1..count {
            let n = r.int()?;
            let record = Record::parse(r.take(n as usize)?)?;
            if record.author == own {
                let shadow = r.long()?;
                if shadow > 0 {
                    d.shadow.insert(record.path.clone(), shadow);
                }
            }
            if d.active() && d.members.contains_key(&record.author) {
                d.store(record, None)?
            }
        }
        for _ in 0..r.int()? {
            let a = r.array()?;
            let p = r.string()?;
            let s = r.long()?;
            if !valid_path(p, false) {
                return Err("format");
            }
            if d.active() && d.members.contains_key(&a) {
                let x = d.applied.entry((a, p.into())).or_default();
                *x = (*x).max(s)
            }
        }
        if !r.0.is_empty() {
            return Err("format");
        }
        Ok(d)
    }
    pub fn initialize_seq(&mut self, bound: u64, now: u64) {
        let high = self
            .index
            .get(&self.own)
            .and_then(|i| i.last_key_value())
            .map_or(0, |(s, _)| *s)
            .max(self.mark(self.own));
        self.next = high
            .saturating_add(1)
            .max(if bound == 0 { now } else { bound });
        self.bound = self.next;
    }
    pub fn reserve(&self) -> Check<u64> {
        self.next.checked_add(SEQ_BLOCK).ok_or("sequence exhausted")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::*;
    #[test]
    fn round_trip() {
        let (mut d, k) = fixture();
        d.accept(rec(&k, 1, "a", 10), 1).unwrap();
        d.accept(rec(&k, 2, "a", 4), 1).unwrap();
        d.applied.insert((d.own, "b".into()), 4);
        let mut b = d.snapshot();
        let mut copy = Db::restore(d.own, &b, &d.manifest.root_keys).unwrap();
        assert_eq!(b, copy.snapshot());
        copy.initialize_seq(0, 1);
        assert_eq!(copy.next, 3);
        assert_eq!(copy.reserve(), Ok(1027));
        b[4] ^= 1;
        assert!(Db::restore(d.own, &b, &d.manifest.root_keys).is_err());
    }
    proptest::proptest! {#[test]fn fuzz(t in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)){let mut b=HEADER.to_vec();b.extend(t);b.extend(blake3::hash(&b).as_bytes());let _=Db::restore([0;16],&b,&[]);}}
}
