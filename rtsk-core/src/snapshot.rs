//! Portable state without transport state or private keys.
use crate::{
    consts::*,
    db::{Db, Topic},
    id::*,
    record::*,
};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write as Sink},
    sync::Arc,
};

const HEADER: &[u8] = b"RTSKSNAP\x01";

/// Immutable view for a background writer. Only metadata is copied.
pub struct Snapshot {
    marks: BTreeMap<Id, u64>,
    records: Vec<(Arc<[u8]>, Option<u64>)>,
    applied: BTreeMap<Topic, u64>,
    epochs: Vec<(Id, (u32, u64))>,
}
impl Snapshot {
    pub fn encode(&self, mut sink: impl Sink) -> io::Result<()> {
        let mut hash = blake3::Hasher::new();
        let mut put = |bytes: &[u8]| {
            hash.update(bytes);
            sink.write_all(bytes)
        };
        put(HEADER)?;
        put(&(self.marks.len() as u32).to_be_bytes())?;
        for (a, w) in &self.marks {
            put(a)?;
            put(&w.to_be_bytes())?;
        }
        put(&(self.records.len() as u32).to_be_bytes())?;
        for (raw, shadow) in &self.records {
            put(&(raw.len() as u32).to_be_bytes())?;
            put(raw)?;
            if let Some(s) = shadow {
                put(&s.to_be_bytes())?;
            }
        }
        put(&(self.applied.len() as u32).to_be_bytes())?;
        for ((a, p), s) in &self.applied {
            put(a)?;
            put(&(p.len() as u16).to_be_bytes())?;
            put(p.as_bytes())?;
            put(&s.to_be_bytes())?;
        }
        put(&(self.epochs.len() as u32).to_be_bytes())?;
        for (a, (e, c)) in &self.epochs {
            put(a)?;
            put(&e.to_be_bytes())?;
            put(&c.to_be_bytes())?;
        }
        sink.write_all(hash.finalize().as_bytes())
    }
}
struct Input<R> {
    src: R,
    hash: blake3::Hasher,
}
impl<R: Read> Input<R> {
    fn read(&mut self, b: &mut [u8]) -> Check<()> {
        self.src.read_exact(b).map_err(|_| "truncated snapshot")?;
        self.hash.update(b);
        Ok(())
    }
    fn array<const N: usize>(&mut self) -> Check<[u8; N]> {
        let mut b = [0; N];
        self.read(&mut b)?;
        Ok(b)
    }
    fn int(&mut self) -> Check<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn long(&mut self) -> Check<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn record(&mut self, buf: &mut Vec<u8>) -> Check<()> {
        let n = self.int()? as usize;
        if n > MAX_RECORD {
            return Err("format");
        }
        buf.resize(n, 0);
        self.read(buf)
    }
    fn finish(mut self) -> Check<()> {
        let mut sum = [0; 32];
        self.src.read_exact(&mut sum).map_err(|_| "checksum")?;
        if self.hash.finalize().as_bytes() != &sum || !matches!(self.src.read(&mut [0]), Ok(0)) {
            return Err("checksum");
        }
        Ok(())
    }
}
impl Db {
    pub fn snapshot_view(&self) -> Snapshot {
        let mut records = Vec::with_capacity(self.records.len() + 1);
        records.push((self.signed.raw.clone(), None));
        for (a, index) in &self.index {
            for path in index.values() {
                let r = &self.records[&(*a, path.clone())];
                let shadow = (*a == self.own).then(|| self.shadow.get(path).copied().unwrap_or(0));
                records.push((r.raw.clone(), shadow));
            }
        }
        Snapshot {
            marks: self.marks.clone(),
            records,
            applied: self.applied.clone(),
            // Only current members: the list stays within the manifest.
            epochs: (self.epochs.iter())
                .filter(|(a, _)| self.members.contains_key(*a) && **a != self.own)
                .map(|(a, e)| (*a, *e))
                .collect(),
        }
    }
    pub fn snapshot(&self) -> Vec<u8> {
        let mut bytes = vec![];
        self.snapshot_view()
            .encode(&mut bytes)
            .expect("Vec accepts all bytes");
        bytes
    }
    pub fn restore(own: Id, b: &[u8], roots: &[String]) -> Check<Self> {
        Self::decode_snapshot(own, b, roots)
    }
    pub fn decode_snapshot(own: Id, src: impl Read, roots: &[String]) -> Check<Self> {
        let mut r = Input {
            src,
            hash: blake3::Hasher::new(),
        };
        if r.array::<9>()? != HEADER {
            return Err("format");
        }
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
        let mut buf = vec![];
        r.record(&mut buf)?;
        let mut d = Self::new(own, &buf, roots)?;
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
            r.record(&mut buf)?;
            let record = Record::parse(&buf)?;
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
            let len = u16::from_be_bytes(r.array()?) as usize;
            if len > 255 {
                return Err("format");
            }
            buf.resize(len, 0);
            r.read(&mut buf)?;
            let p = std::str::from_utf8(&buf).map_err(|_| "format")?;
            let s = r.long()?;
            if !valid_path(p, false) {
                return Err("format");
            }
            if d.active() && d.members.contains_key(&a) {
                let x = d.applied.entry((a, p.into())).or_default();
                *x = (*x).max(s)
            }
        }
        let n = r.int()?;
        if n > 250 {
            return Err("format");
        }
        for _ in 0..n {
            let a = r.array()?;
            let e = u32::from_be_bytes(r.array()?);
            let c = u64::from_be_bytes(r.array()?);
            // Kept also while excluded: the node still takes manifests
            // from members and needs their replay state.
            if d.members.contains_key(&a) && a != own {
                d.epochs.insert(a, (e, c));
            }
        }
        r.finish()?;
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
        // An outsider's epoch and the own one are not kept; a member's
        // survives (node_tests: a_restored_node_keeps_peer_epochs).
        d.epochs.insert([7; 16], (5, 1));
        d.epochs.insert(d.own, (6, 1));
        let mut b = d.snapshot();
        let mut copy = Db::restore(d.own, &b, &d.manifest.root_keys).unwrap();
        assert!(copy.epochs.is_empty());
        assert_eq!(b, copy.snapshot());
        copy.initialize_seq(0, 1);
        assert_eq!(copy.next, 3);
        assert_eq!(copy.reserve(), Ok(1027));
        b[4] ^= 1;
        assert!(Db::restore(d.own, &b, &d.manifest.root_keys).is_err());
        // Peer epochs are counted entries id:16 epoch:4 counter:8 before the
        // checksum.
        b[4] ^= 1;
        let end = b.len() - 32;
        assert_eq!(b[end - 4..end], [0; 4]);
        let mut more = b[..end - 4].to_vec();
        more.extend(1u32.to_be_bytes());
        more.extend([7; 16]);
        more.extend(9u32.to_be_bytes());
        more.extend(3u64.to_be_bytes());
        more.extend(blake3::hash(&more).as_bytes());
        let copy = Db::restore(d.own, &more, &d.manifest.root_keys).unwrap();
        assert!(copy.epochs.is_empty());
        let mut many = b[..end - 4].to_vec();
        many.extend(251u32.to_be_bytes());
        many.extend(blake3::hash(&many).as_bytes());
        assert_eq!(
            Db::restore(d.own, &many, &d.manifest.root_keys).err(),
            Some("format")
        );
    }
    #[test]
    fn frozen_view_and_stream_boundaries() {
        let (mut d, k) = fixture();
        d.accept(rec(&k, 1, "a", 10), 1).unwrap();
        let view = d.snapshot_view();
        let original = d.snapshot();
        d.accept(rec(&k, 2, "a", 11), 1).unwrap();
        let mut bytes = vec![];
        view.encode(&mut bytes).unwrap();
        assert_eq!(bytes, original);
        let roots = &d.manifest.root_keys;
        let stream = std::io::BufReader::with_capacity(3, bytes.as_slice());
        let copy = Db::decode_snapshot(d.own, stream, roots).unwrap();
        assert_eq!(copy.snapshot(), original);
        for n in [0, 9, bytes.len() / 2, bytes.len() - 1] {
            assert!(Db::restore(d.own, &bytes[..n], roots).is_err());
        }
        bytes.push(0);
        assert!(Db::restore(d.own, &bytes, roots).is_err());
    }
    proptest::proptest! {#[test]fn fuzz(t in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)){let mut b=HEADER.to_vec();b.extend(t);b.extend(blake3::hash(&b).as_bytes());let _=Db::restore([0;16],&b,&[]);}}
}
