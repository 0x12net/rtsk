//! Current values, per-author indices and authenticated progress.
use crate::{consts::*, id::*, manifest::*, record::*};
use std::collections::{BTreeMap, HashMap};
pub type Topic = (Id, String);
#[derive(serde::Deserialize)]
pub struct Status {
    pub addr: Vec<std::net::SocketAddr>,
    pub at: u64,
    /// The sender's configured MTU. Anything but an integer in
    /// MTU_MIN..=MTU_MAX counts as none.
    #[serde(default)]
    pub mtu: serde_json::Value,
}
pub struct Db {
    pub own: Id,
    pub manifest: Manifest,
    pub signed: Record,
    pub marks: BTreeMap<Id, u64>,
    pub records: HashMap<Topic, Record>,
    pub index: BTreeMap<Id, BTreeMap<u64, String>>,
    pub members: BTreeMap<Id, Member>,
    pub applied: BTreeMap<Topic, u64>,
    pub shadow: BTreeMap<String, u64>,
    /// Highest epoch and counter seen per member, kept in the snapshot so
    /// that a restarted node still refuses lower ones (D-17).
    pub epochs: BTreeMap<Id, (u32, u64)>,
    pub clones: u64,
    pub next: u64,
    pub bound: u64,
}
impl Db {
    pub fn new(own: Id, bytes: &[u8], roots: &[String]) -> Check<Self> {
        let signed = Record::parse(bytes)?;
        let manifest = Manifest::check(&signed, roots)?;
        let mut db = Self {
            own,
            signed,
            manifest,
            marks: Default::default(),
            records: Default::default(),
            index: Default::default(),
            members: Default::default(),
            shadow: Default::default(),
            applied: Default::default(),
            epochs: Default::default(),
            clones: 0,
            next: 1,
            bound: 1,
        };
        db.refresh();
        Ok(db)
    }
    pub fn active(&self) -> bool {
        self.members.contains_key(&self.own)
    }
    pub fn mark(&self, a: Id) -> u64 {
        self.marks.get(&a).copied().unwrap_or(0)
    }
    pub fn get(&self, a: Id, p: &str) -> Option<&Record> {
        self.records.get(&(a, p.into()))
    }
    pub(crate) fn refresh(&mut self) {
        self.members = self
            .manifest
            .nodes
            .iter()
            .map(|m| (m.id(), m.clone()))
            .collect();
        let active = self.active();
        let keep = |a: &Id| active && self.members.contains_key(a);
        self.index.retain(|a, _| keep(a));
        self.records.retain(|(a, _), _| keep(a));
        self.marks.retain(|a, _| {
            keep(a)
                || self
                    .manifest
                    .root_keys
                    .iter()
                    .any(|k| unhex(k).is_ok_and(|b| id(&b) == *a))
        });
        self.applied.retain(|(a, _), _| keep(a));
        let members = &self.members;
        self.epochs.retain(|a, _| members.contains_key(a));
        if !active {
            self.shadow.clear()
        }
        self.marks.insert(self.signed.author, self.signed.seq);
    }
    pub fn install(&mut self, r: Record) -> Check<()> {
        let m = Manifest::check(&r, &self.manifest.root_keys)?;
        if m.serial < self.manifest.serial
            || m.serial == self.manifest.serial && r.hash >= self.signed.hash
        {
            return Err("stale");
        }
        self.manifest = m;
        self.signed = r;
        self.refresh();
        Ok(())
    }
    pub fn advance(&mut self, a: Id, n: u64) {
        let mut w = self.mark(a).max(n);
        if let Some(idx) = self.index.get(&a) {
            for (&s, p) in idx.range((std::ops::Bound::Excluded(w), std::ops::Bound::Unbounded)) {
                if self.get(a, p).unwrap().prev == w {
                    w = s
                }
            }
        }
        self.marks.insert(a, w);
    }
    pub fn remove(&mut self, t: &Topic) {
        if let Some(r) = self.records.remove(t) {
            self.index.get_mut(&r.author).unwrap().remove(&r.seq);
            if r.author == self.own {
                self.shadow.remove(&r.path);
            }
        }
    }
    pub fn accept(&mut self, r: Record, now: u64) -> Check<()> {
        let a = r.author;
        let prev = r.prev;
        let seq = r.seq;
        let result = self.store(r, Some(now));
        if matches!(result, Ok(()) | Err("dup" | "stale" | "expired")) && self.mark(a) == prev {
            self.advance(a, seq)
        }
        result
    }
    pub(crate) fn store(&mut self, r: Record, now: Option<u64>) -> Check<()> {
        let a = r.author;
        let t = (a, r.path.clone());
        let own = a == self.own;
        if !self.active() || r.path == "_manifest" {
            return Err("member");
        }
        let member = self.members.get(&a).ok_or("member")?;
        let old = self.records.get(&t);
        if old.is_some_and(|o| o.hash == r.hash) {
            return Err("dup");
        }
        if let Some(now) = now {
            if !r.verify(&unhex(&member.key).unwrap()) {
                return Err("sig");
            }
            if r.expires == 0 {
                return Err("format");
            }
            if r.expires > now.saturating_add(TTL_MAX + CLOCK_SKEW) {
                return Err("future");
            }
            if r.expires <= now {
                return Err("expired");
            }
            // Below the watermark every current record is present, so a record
            // for an absent topic was superseded, expired or purged (D-08).
            // Own records return during recovery and a used sequence is a clone;
            // a clone of a request is the author's own choice and grants nothing.
            if old.is_none()
                && !own
                && r.seq <= self.mark(a)
                && self.index.get(&a).is_none_or(|i| !i.contains_key(&r.seq))
            {
                return Err("stale");
            }
            if r.path == "_node" {
                // Status lies outside the topic quota, so it has its own limits (D-05).
                if r.value().len() > NODE_MAX {
                    return Err("format");
                }
                let data: Status = serde_json::from_slice(r.value()).map_err(|_| "format")?;
                if data.addr.is_empty()
                    || data.addr.len() > NODE_ADDRS
                    || data.addr.iter().any(|x| x.ip().is_unspecified())
                {
                    return Err("format");
                }
                if data.at > now.saturating_add(CLOCK_SKEW) {
                    return Err("future");
                }
            }
        }
        let mut conflict = None;
        if let Some(p) = self.index.get(&a).and_then(|i| i.get(&r.seq)) {
            self.clones += 1;
            if self.get(a, p).unwrap().hash < r.hash {
                return Err("stale");
            }
            if p != &r.path {
                conflict = Some((a, p.clone()))
            }
        }
        if old.is_some_and(|o| o.seq > r.seq) {
            return Err("stale");
        }
        if r.path != "_node" {
            let mut count = 1;
            let mut size = r.raw.len();
            if let Some(idx) = self.index.get(&a) {
                for (seq, p) in idx {
                    if p != &r.path && p != "_node" && *seq != r.seq {
                        count += 1;
                        size += self.get(a, p).unwrap().raw.len()
                    }
                }
            }
            if count > QUOTA_TOPICS || size > QUOTA_BYTES {
                return Err("quota");
            }
        }
        if own {
            if let Some(o) = old {
                let s = self.shadow.entry(r.path.clone()).or_default();
                *s = (*s).max(o.expires)
            }
            if let Some((from, seq)) = source(r.props())? {
                let x = self.applied.entry((from, r.path.clone())).or_default();
                *x = (*x).max(seq)
            }
        }
        if let Some(other) = conflict {
            self.remove(&other)
        }
        let idx = self.index.entry(a).or_default();
        let seq = r.seq;
        idx.insert(seq, r.path.clone());
        if let Some(old) = self.records.insert(t, r)
            && old.seq != seq
        {
            idx.remove(&old.seq);
        }
        Ok(())
    }
    pub fn gc(&mut self, now: u64) -> Vec<(String, u64)> {
        let mut expired: Vec<_> = self
            .records
            .iter()
            .filter(|(_, r)| r.expires <= now)
            .map(|(t, _)| t.clone())
            .collect();
        expired.sort();
        let mut shadows = vec![];
        for t in expired {
            if t.0 == self.own
                && let Some(&s) = self.shadow.get(&t.1)
                && s > now
            {
                shadows.push((t.1.clone(), s))
            }
            self.remove(&t)
        }
        // Unresolved sequence gaps still need the per-path replay guard.
        let prefix = format!("_to/{}/", hex(&self.own));
        self.applied.retain(|(a, path), seq| {
            *seq > self.marks.get(a).copied().unwrap_or(0)
                || self.records.contains_key(&(*a, format!("{prefix}{path}")))
        });
        shadows
    }
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    pub fn fixture() -> (Db, SigningKey) {
        let key = SigningKey::from_bytes(&[1; 32]);
        let root = SigningKey::from_bytes(&[2; 32]);
        let m = Manifest {
            network: "n".into(),
            v: 1,
            serial: 1,
            root_keys: vec![hex(root.verifying_key().as_bytes())],
            nodes: vec![Member {
                key: hex(key.verifying_key().as_bytes()),
                name: "node".into(),
                addr: vec![],
                tags: vec![],
                accept_to: vec![],
            }],
        };
        (
            Db::new(m.nodes[0].id(), &m.sign(&root).unwrap(), &m.root_keys).unwrap(),
            key,
        )
    }
    pub fn rec(k: &SigningKey, s: u64, p: &str, e: u64) -> Record {
        Record::sign(
            k,
            s,
            s - 1,
            Write {
                path: p,
                value: b"x",
                props: &[],
                expires: e,
                flags: 0,
            },
        )
        .unwrap()
    }
    #[test]
    fn progress() {
        let (mut d, k) = fixture();
        d.accept(rec(&k, 3, "a", 20), 5).unwrap();
        assert_eq!(d.accept(rec(&k, 1, "a", 21), 5), Err("stale"));
        assert_eq!(d.accept(rec(&k, 2, "b", 1), 5), Err("expired"));
        assert_eq!(d.mark(d.own), 3);
        assert_eq!(d.accept(rec(&k, 3, "a", 20), 5), Err("dup"));
        assert_eq!(d.accept(rec(&k, 4, "a", TTL_MAX + 1000), 5), Err("future"));
        assert_eq!(d.accept(rec(&k, 4, "a", 0), 5), Err("format"));
        d.accept(rec(&k, 4, "a", 10), 5).unwrap();
        assert_eq!(d.gc(10), vec![("a".into(), 20)]);
    }
    #[test]
    fn reject() {
        let (mut d, k) = fixture();
        let mut r = rec(&k, 1, "a", 3);
        let mut bytes = r.raw.to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        assert_eq!(d.accept(Record::parse(&bytes).unwrap(), 1), Err("sig"));
        r.author = [0; 16];
        assert_eq!(d.accept(r, 1), Err("member"));
        assert_eq!(d.install(d.signed.clone()), Err("stale"));
        assert!(matches!(Manifest::check(&d.signed, &[]), Err("root")));
        let mut bad = d.signed.raw.to_vec();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(d.install(Record::parse(&bad).unwrap()), Err("manifest"));
    }
    #[test]
    fn superseded_record_stays_gone_after_expiry() {
        let (mut d, _) = fixture();
        let other = SigningKey::from_bytes(&[3; 32]);
        d.manifest.nodes.push(Member {
            key: hex(other.verifying_key().as_bytes()),
            name: "other".into(),
            addr: vec![],
            tags: vec![],
            accept_to: vec![],
        });
        d.refresh();
        d.accept(rec(&other, 1, "a", 1000), 10).unwrap();
        d.accept(rec(&other, 2, "a", 20), 10).unwrap();
        d.gc(20);
        let a = id(other.verifying_key().as_bytes());
        assert!(d.get(a, "a").is_none());
        assert_eq!(d.accept(rec(&other, 1, "a", 1000), 21), Err("stale"));
        assert!(d.get(a, "a").is_none());
        // A clone of a held sequence still reaches clone handling.
        d.accept(rec(&other, 3, "b", 1000), 21).unwrap();
        let clones = d.clones;
        let _ = d.accept(rec(&other, 3, "c", 1000), 21);
        assert_eq!(d.clones, clones + 1);
        // Own records below the own mark return during recovery.
        let own = SigningKey::from_bytes(&[1; 32]);
        d.accept(rec(&own, 1, "x", 1000), 21).unwrap();
        d.accept(rec(&own, 2, "y", 1000), 21).unwrap();
        d.remove(&(d.own, "x".into()));
        assert!(d.accept(rec(&own, 1, "x", 1000), 21).is_ok());
    }
    #[test]
    fn node_status_limits() {
        let (mut d, k) = fixture();
        let status = |addrs: usize, pad: usize| {
            let addr: Vec<_> = (0..addrs).map(|i| format!("\"10.0.0.{i}:1\"")).collect();
            let head = format!(r#"{{"addr":[{}],"at":1,"pad":""#, addr.join(","));
            format!("{head}{}\"}}", "x".repeat(pad - head.len() - 2))
        };
        let write = |seq, value: &str| {
            Record::sign(
                &k,
                seq,
                seq - 1,
                Write {
                    path: "_node",
                    value: value.as_bytes(),
                    props: &[],
                    flags: 2,
                    expires: 100,
                },
            )
            .unwrap()
        };
        assert_eq!(status(8, NODE_MAX).len(), NODE_MAX);
        assert!(d.accept(write(1, &status(8, NODE_MAX)), 10).is_ok());
        assert_eq!(
            d.accept(write(2, &status(8, NODE_MAX + 1)), 10),
            Err("format")
        );
        assert_eq!(d.accept(write(3, &status(9, 200)), 10), Err("format"));
    }
    #[test]
    fn clone_and_quota() {
        let (mut d, k) = fixture();
        let a = rec(&k, 1, "a", 20);
        let b = rec(&k, 1, "b", 20);
        let hash = a.hash.min(b.hash);
        d.accept(a, 1).unwrap();
        let _ = d.accept(b, 1);
        assert_eq!(d.records.values().next().unwrap().hash, hash);
        assert_eq!(d.clones, 1);
        for i in 2..=256 {
            d.accept(rec(&k, i, &i.to_string(), 20), 1).unwrap()
        }
        assert_eq!(d.accept(rec(&k, 257, "over", 20), 1), Err("quota"));
    }
}
