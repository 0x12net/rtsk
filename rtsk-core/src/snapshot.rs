//! Portable state without transport state or private keys. The manifest
//! lives in the trust file of the host, so a snapshot is read into a base
//! built from it.
use crate::{consts::*, db::Db, id::*, record::*};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write as Sink},
    sync::Arc,
};

const HEADER: &[u8] = b"RTSKSNAP\x01";

/// Immutable view for a background writer. Only metadata is copied.
pub struct Snapshot {
    wall: u64,
    marks: BTreeMap<Id, u64>,
    records: Vec<(Arc<[u8]>, Option<u64>)>,
}
impl Snapshot {
    pub fn encode(&self, mut sink: impl Sink) -> io::Result<()> {
        let mut hash = blake3::Hasher::new();
        let mut put = |bytes: &[u8]| {
            hash.update(bytes);
            sink.write_all(bytes)
        };
        put(HEADER)?;
        put(&self.wall.to_be_bytes())?;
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
        sink.write_all(hash.finalize().as_bytes())
    }
}
struct Input<R> {
    src: R,
    hash: blake3::Hasher,
}
impl<R: Read> Input<R> {
    fn read(&mut self, b: &mut [u8]) -> Check<()> {
        self.src.read_exact(b).map_err(|_| Reason::Truncated)?;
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
            return Err(Reason::Format);
        }
        buf.resize(n, 0);
        self.read(buf)
    }
    fn finish(mut self) -> Check<()> {
        let mut sum = [0; 32];
        self.src
            .read_exact(&mut sum)
            .map_err(|_| Reason::Checksum)?;
        if self.hash.finalize().as_bytes() != &sum || !matches!(self.src.read(&mut [0]), Ok(0)) {
            return Err(Reason::Checksum);
        }
        Ok(())
    }
}
impl Db {
    pub fn snapshot_view(&self) -> Snapshot {
        let mut records = Vec::with_capacity(self.records.len());
        for (a, index) in &self.index {
            for path in index.values() {
                let r = &self.records[&(*a, path.clone())];
                let shadow = (*a == self.own).then(|| self.shadow.get(path).copied().unwrap_or(0));
                records.push((r.raw.clone(), shadow));
            }
        }
        Snapshot {
            wall: self.wall,
            marks: self.marks.clone(),
            records,
        }
    }
    pub fn snapshot(&self) -> Vec<u8> {
        let mut bytes = vec![];
        self.snapshot_view()
            .encode(&mut bytes)
            .expect("Vec accepts all bytes");
        bytes
    }
    /// Read a snapshot into this base, which holds the installed manifest
    /// and nothing else.
    pub fn restore(self, b: &[u8]) -> Check<Self> {
        self.decode_snapshot(b)
    }
    pub fn decode_snapshot(mut self, src: impl Read) -> Check<Self> {
        let own = self.own;
        let d = &mut self;
        let mut r = Input {
            src,
            hash: blake3::Hasher::new(),
        };
        if r.array::<9>()? != HEADER {
            return Err(Reason::Format);
        }
        let wall = r.long()?;
        let n = r.int()?;
        if n > 258 {
            return Err(Reason::Format);
        }
        let mut marks = std::collections::BTreeMap::new();
        for _ in 0..n {
            marks.insert(r.array()?, r.long()?);
        }
        let count = r.int()?;
        if count as usize > 250 * (QUOTA_TOPICS + RESERVE_TOPICS) {
            return Err(Reason::Format);
        }
        let mut buf = vec![];
        d.wall = wall;
        for (a, w) in marks {
            if d.members.contains_key(&a)
                || d.manifest
                    .root_keys
                    .iter()
                    .any(|s| unhex(s).is_ok_and(|k| id(&k) == a))
            {
                d.marks.insert(a, w);
            }
        }
        for _ in 0..count {
            r.record(&mut buf)?;
            let record = Record::parse(&buf)?;
            if record.author == own {
                let shadow = r.long()?;
                if shadow > 0 {
                    d.shadow.insert(record.path.clone(), shadow);
                }
            }
            if d.members.contains_key(&record.author) {
                d.store(record, None)?
            }
        }
        r.finish()?;
        Ok(self)
    }
    /// The next own sequence: above every own one held and at least the
    /// saved bound. Without a seq file (`bound` zero) the node continues
    /// SEQ_GAP above the highest own sequence seen once its startup window
    /// closes (`Node::settle`).
    pub fn initialize_seq(&mut self, bound: u64) {
        let high = self
            .index
            .get(&self.own)
            .and_then(|i| i.last_key_value())
            .map_or(0, |(s, _)| *s)
            .max(self.mark(self.own));
        self.next = high.saturating_add(1).max(bound);
        self.bound = self.next;
    }
    pub fn reserve(&self) -> Check<u64> {
        self.next.checked_add(SEQ_BLOCK).ok_or(Reason::Exhausted)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::*;
    /// A base with the same manifest and nothing else, as the host builds
    /// from its trust file.
    fn base(d: &Db) -> Db {
        Db::new(d.own, &d.signed.raw, &d.manifest.root_keys).unwrap()
    }
    #[test]
    fn round_trip() {
        let (mut d, k) = fixture();
        d.accept(rec(&k, 1, "a", 10), 1).unwrap();
        d.accept(rec(&k, 2, "a", 4), 1).unwrap();
        // The wall time follows the header: the clock floor of the next start.
        d.wall = 0x0102_0304;
        let mut b = d.snapshot();
        let mut copy = base(&d).restore(&b).unwrap();
        assert_eq!(copy.wall, 0x0102_0304);
        assert_eq!(b[9..17], 0x0102_0304u64.to_be_bytes());
        assert_eq!(b, copy.snapshot());
        copy.initialize_seq(0);
        assert_eq!(copy.next, 3);
        assert_eq!(copy.reserve(), Ok(1027));
        b[4] ^= 1;
        assert!(base(&d).restore(&b).is_err());
        // The checksum follows the records: no transport state.
        b[4] ^= 1;
        let end = b.len() - 32;
        let mut more = b[..end].to_vec();
        more.extend(0u32.to_be_bytes());
        more.extend(blake3::hash(&more).as_bytes());
        assert_eq!(base(&d).restore(&more).err(), Some(Reason::Checksum));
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
        let stream = std::io::BufReader::with_capacity(3, bytes.as_slice());
        let copy = base(&d).decode_snapshot(stream).unwrap();
        assert_eq!(copy.snapshot(), original);
        for n in [0, 9, bytes.len() / 2, bytes.len() - 1] {
            assert!(base(&d).restore(&bytes[..n]).is_err());
        }
        bytes.push(0);
        assert!(base(&d).restore(&bytes).is_err());
    }
    proptest::proptest! {#[test]fn fuzz(t in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)){let mut b=HEADER.to_vec();b.extend(t);b.extend(blake3::hash(&b).as_bytes());let _=fixture().0.restore(&b);}}
}
