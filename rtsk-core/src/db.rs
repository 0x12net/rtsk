//! Current values, per-author indices, the hash tree and the own shadows.
//!
//! A record leaves the tree TREE_MARGIN before its expiry and the base
//! TREE_MARGIN + CLOCK_SKEW after it: until then it is kept, so the
//! sequence rule refuses its older versions as `stale`, and it counts
//! toward no quota (REQUIREMENTS.md, Records and lifetime).
use crate::{consts::*, id::*, manifest::*, record::*, tree::Tree};
use std::collections::{BTreeMap, HashMap, HashSet};
pub type Topic = (Id, String);
/// A `_node` value: exactly these fields.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub addr: Vec<std::net::SocketAddr>,
    pub version: String,
    pub manifest: u64,
}
pub struct Db {
    pub own: Id,
    pub manifest: Manifest,
    pub signed: Record,
    pub records: HashMap<Topic, Record>,
    hashes: HashSet<Id>,
    pub index: BTreeMap<Id, BTreeMap<u64, String>>,
    pub members: BTreeMap<Id, Member>,
    /// Per own path, the greatest expiry of its superseded versions.
    pub shadow: BTreeMap<String, u64>,
    /// The records more than TREE_MARGIN from expiry, as of the last GC.
    pub tree: Tree,
    pub clones: u64,
    /// Unix seconds of the system clock, never below the clock floor; the
    /// snapshot keeps it as the floor of the next start.
    pub wall: u64,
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
            records: Default::default(),
            hashes: Default::default(),
            index: Default::default(),
            members: Default::default(),
            shadow: Default::default(),
            tree: Default::default(),
            clones: 0,
            wall: 0,
            next: 1,
            bound: 1,
        };
        db.refresh();
        Ok(db)
    }
    pub fn get(&self, a: Id, p: &str) -> Option<&Record> {
        self.records.get(&(a, p.into()))
    }
    pub(crate) fn holds(&self, hash: &Id) -> bool {
        self.signed.hash == *hash || self.hashes.contains(hash)
    }
    /// The highest own sequence held.
    pub fn top(&self) -> u64 {
        (self.index.get(&self.own))
            .and_then(|m| m.last_key_value())
            .map_or(0, |(s, _)| *s)
    }
    pub(crate) fn refresh(&mut self) {
        self.members = self
            .manifest
            .nodes
            .iter()
            .map(|m| (m.id(), m.clone()))
            .collect();
        let gone: Vec<Topic> = (self.records.keys())
            .filter(|(a, _)| !self.members.contains_key(a))
            .cloned()
            .collect();
        for t in gone {
            self.remove(&t)
        }
        let keep = |a: &Id| self.members.contains_key(a);
        self.index.retain(|a, _| keep(a));
    }
    pub fn install(&mut self, r: Record) -> Check<()> {
        let m = Manifest::check(&r, &self.manifest.root_keys)?;
        if m.serial < self.manifest.serial
            || m.serial == self.manifest.serial && r.hash >= self.signed.hash
        {
            return Err(Reason::Stale);
        }
        self.manifest = m;
        self.signed = r;
        self.refresh();
        Ok(())
    }
    pub fn remove(&mut self, t: &Topic) {
        if let Some(r) = self.records.remove(t) {
            self.hashes.remove(&r.hash);
            self.index.get_mut(&r.author).unwrap().remove(&r.seq);
            self.tree.remove(&r.author, &r.path);
        }
    }
    pub fn accept(&mut self, r: Record, now: u64) -> Check<()> {
        self.store(r, Some(now))
    }
    /// Rebuild the tree from the base at `now`: as GC leaves it.
    pub fn retree(&mut self, now: u64) {
        self.tree = Default::default();
        for ((a, p), r) in &self.records {
            if r.expires > now + TREE_MARGIN {
                self.tree.insert(a, p, r.seq, r.hash)
            }
        }
    }
    /// The expiry of a tombstone of own `path` signed at `now`: the later of
    /// now + APP_TTL and the expiry of every version it supersedes.
    pub fn tombstone_expiry(&self, path: &str, now: u64) -> u64 {
        let current = self.get(self.own, path).map_or(0, |r| r.expires);
        let shadow = self.shadow.get(path).copied().unwrap_or(0);
        (now + APP_TTL).max(current).max(shadow)
    }
    pub(crate) fn store(&mut self, r: Record, now: Option<u64>) -> Check<()> {
        let a = r.author;
        let t = (a, r.path.clone());
        let own = a == self.own;
        if r.path == "_manifest" {
            return Err(Reason::Member);
        }
        let member = self.members.get(&a).ok_or(Reason::Member)?;
        let old = self.records.get(&t);
        if old.is_some_and(|o| o.hash == r.hash) {
            return Err(Reason::Dup);
        }
        if let Some(now) = now {
            if !r.verify(&unhex(&member.key).unwrap()) {
                return Err(Reason::Sig);
            }
            if r.expires == 0 {
                return Err(Reason::Format);
            }
            if r.expires > now.saturating_add(TTL_MAX + CLOCK_SKEW) {
                return Err(Reason::Future);
            }
            if r.expires <= now {
                return Err(Reason::Expired);
            }
            if r.path == "_node" {
                // Status lies outside the topic quota, so it has its own limits (D-05).
                if r.value().len() > NODE_MAX {
                    return Err(Reason::Format);
                }
                let data: Status = serde_json::from_slice(r.value()).map_err(|_| Reason::Format)?;
                if data.addr.is_empty()
                    || data.addr.len() > NODE_ADDRS
                    || data.addr.iter().any(|x| x.ip().is_unspecified())
                {
                    return Err(Reason::Format);
                }
            }
            if r.path == "_sub" {
                crate::sub::parse(r.value())?;
            }
        }
        let now = now.unwrap_or(self.wall);
        let mut conflict = None;
        if let Some(p) = self.index.get(&a).and_then(|i| i.get(&r.seq)) {
            self.clones += 1;
            if self.get(a, p).unwrap().hash < r.hash {
                return Err(Reason::Stale);
            }
            if p != &r.path {
                conflict = Some((a, p.clone()))
            }
        }
        if old.is_some_and(|o| o.seq > r.seq) {
            return Err(Reason::Stale);
        }
        if !reserved(&r.path) {
            // Live values and tombstones count apart; kept expired records
            // count toward no quota.
            let (mut live, mut dead, mut size) = (0, 0, 0);
            let mut count = |x: &Record| {
                if x.expires > now {
                    if x.flags & 1 == 0 {
                        live += 1
                    } else {
                        dead += 1
                    }
                    size += x.raw.len()
                }
            };
            count(&r);
            if let Some(idx) = self.index.get(&a) {
                for (seq, p) in idx {
                    if p != &r.path && !reserved(p) && *seq != r.seq {
                        count(self.get(a, p).unwrap())
                    }
                }
            }
            if live > QUOTA_TOPICS || dead > QUOTA_TOMBSTONES || size > QUOTA_BYTES {
                return Err(Reason::Quota);
            }
        }
        if own && let Some(o) = old {
            let s = self.shadow.entry(r.path.clone()).or_default();
            *s = (*s).max(o.expires)
        }
        if let Some(other) = conflict {
            self.remove(&other)
        }
        if r.expires > now + TREE_MARGIN {
            self.tree.insert(&a, &r.path, r.seq, r.hash)
        } else {
            self.tree.remove(&a, &r.path)
        }
        let idx = self.index.entry(a).or_default();
        let seq = r.seq;
        idx.insert(seq, r.path.clone());
        self.hashes.insert(r.hash);
        if let Some(old) = self.records.insert(t, r) {
            self.hashes.remove(&old.hash);
            if old.seq != seq {
                idx.remove(&old.seq);
            }
        }
        Ok(())
    }
    /// Take out of the tree the records within TREE_MARGIN of expiry, and
    /// out of the base those TREE_MARGIN + CLOCK_SKEW past it, except an
    /// own record whose tombstone is still due. Returns the own paths whose
    /// tombstone is due, with its expiry: an expired own record with a
    /// later shadow_until (PROTOCOL.md, lifetime; D-22).
    pub fn gc(&mut self, now: u64) -> Vec<(String, u64)> {
        self.shadow.retain(|_, s| *s > now);
        let mut old: Vec<_> = (self.records.iter())
            .filter(|(_, r)| r.expires <= now + TREE_MARGIN)
            .map(|(t, r)| (t.clone(), r.expires))
            .collect();
        old.sort();
        let mut due = vec![];
        for ((a, p), expires) in old {
            self.tree.remove(&a, &p);
            let pending = a == self.own && self.shadow.contains_key(&p);
            if pending && expires <= now {
                due.push((p.clone(), self.tombstone_expiry(&p, now)))
            }
            if !pending && expires + TREE_MARGIN + CLOCK_SKEW <= now {
                self.remove(&(a, p))
            }
        }
        due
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
            sync: None,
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
    pub fn tomb(k: &SigningKey, s: u64, p: &str, e: u64) -> Record {
        Record::sign(
            k,
            s,
            Write {
                path: p,
                value: b"",
                props: &[],
                expires: e,
                flags: 3,
            },
        )
        .unwrap()
    }
    #[test]
    fn progress() {
        let (mut d, k) = fixture();
        d.accept(rec(&k, 3, "a", 2000), 5).unwrap();
        assert_eq!(d.accept(rec(&k, 1, "a", 2100), 5), Err(Reason::Stale));
        assert_eq!(d.accept(rec(&k, 2, "b", 1), 5), Err(Reason::Expired));
        assert_eq!(d.accept(rec(&k, 3, "a", 2000), 5), Err(Reason::Dup));
        assert_eq!(
            d.accept(rec(&k, 4, "a", TTL_MAX + 1000), 5),
            Err(Reason::Future)
        );
        assert_eq!(d.accept(rec(&k, 4, "a", 0), 5), Err(Reason::Format));
        d.accept(rec(&k, 4, "a", 1000), 5).unwrap();
        assert!(d.gc(999).is_empty());
        // Expired with a later shadow: the tombstone is due, and stays due
        // at each GC until one replaces the record (D-22).
        for t in [1000, 1010, 1990] {
            assert_eq!(d.gc(t), vec![("a".into(), t + APP_TTL)]);
            assert!(d.get(d.own, "a").is_some());
        }
        d.accept(tomb(&k, 5, "a", d.tombstone_expiry("a", 1990)), 1990)
            .unwrap();
        assert!(d.gc(2000).is_empty());
        // Once the superseded version has expired, nothing is due.
        d.accept(rec(&k, 6, "b", 3000), 1990).unwrap();
        d.accept(rec(&k, 7, "b", 2500), 1990).unwrap();
        assert!(d.gc(3001).is_empty());
    }
    /// The tree holds what lies more than TREE_MARGIN from expiry; the base
    /// keeps an expired record TREE_MARGIN + CLOCK_SKEW more, and its older
    /// versions stay `stale` meanwhile.
    #[test]
    fn kept_expired_records() {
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
        let a = id(other.verifying_key().as_bytes());
        d.accept(rec(&other, 1, "a", 5000), 10).unwrap();
        d.accept(rec(&other, 2, "a", 1000), 10).unwrap();
        assert_eq!(d.tree.own(&a, "a").map(|v| v.0), Some(2));
        d.gc(1000 - TREE_MARGIN - 1);
        assert!(d.tree.own(&a, "a").is_some());
        d.gc(1000 - TREE_MARGIN);
        assert!(d.tree.own(&a, "a").is_none() && d.tree.is_empty());
        d.gc(1000);
        assert_eq!(
            d.accept(rec(&other, 1, "a", 5000), 1001),
            Err(Reason::Stale)
        );
        d.gc(1000 + TREE_MARGIN + CLOCK_SKEW - 1);
        assert!(d.get(a, "a").is_some());
        d.gc(1000 + TREE_MARGIN + CLOCK_SKEW);
        assert!(d.get(a, "a").is_none());
        // A clone of a held sequence still reaches clone handling.
        d.accept(rec(&other, 3, "b", 5000), 1300).unwrap();
        let clones = d.clones;
        let _ = d.accept(rec(&other, 3, "c", 5000), 1300);
        assert_eq!(d.clones, clones + 1);
        // A record stored within TREE_MARGIN of expiry stays out of it.
        d.accept(rec(&other, 4, "d", 1300 + TREE_MARGIN), 1300)
            .unwrap();
        assert!(d.tree.own(&a, "d").is_none());
    }
    /// Live values and tombstones count against their own limits; kept
    /// expired records count toward none.
    #[test]
    fn tombstone_quota() {
        let (mut d, k) = fixture();
        for i in 1..=QUOTA_TOMBSTONES as u64 {
            d.accept(tomb(&k, i, &format!("t{i}"), 5000), 10).unwrap();
        }
        assert_eq!(
            d.accept(tomb(&k, 9000, "over", 5000), 10),
            Err(Reason::Quota)
        );
        for i in 0..QUOTA_TOPICS as u64 {
            d.accept(rec(&k, 2000 + i, &format!("v{i}"), 5000), 10)
                .unwrap();
        }
        assert_eq!(
            d.accept(rec(&k, 9001, "over", 5000), 10),
            Err(Reason::Quota)
        );
        // A deletion of a live value at the tombstone limit is refused too.
        assert_eq!(d.accept(tomb(&k, 9002, "v0", 5000), 10), Err(Reason::Quota));
        // Expired, they are kept and count no more.
        d.accept(tomb(&k, 9003, "t1", 20), 10).unwrap();
        assert_eq!(d.accept(tomb(&k, 9004, "v0", 5000), 21), Ok(()));
    }
    #[test]
    fn node_status_limits() {
        let (mut d, k) = fixture();
        let status = |addrs: usize, pad: usize| {
            let addr: Vec<_> = (0..addrs).map(|i| format!("\"10.0.0.{i}:1\"")).collect();
            let head = format!(r#"{{"addr":[{}],"manifest":1,"version":""#, addr.join(","));
            format!("{head}{}\"}}", "x".repeat(pad - head.len() - 2))
        };
        let write = |seq, value: &str| {
            Record::sign(
                &k,
                seq,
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
            Err(Reason::Format)
        );
        assert_eq!(d.accept(write(3, &status(9, 200)), 10), Err(Reason::Format));
        // Exactly addr, version and manifest: an extra or a missing field
        // is refused.
        for (seq, bad) in [
            (
                4,
                r#"{"addr":["10.0.0.1:1"],"version":"1","manifest":1,"at":1}"#,
            ),
            (5, r#"{"addr":["10.0.0.1:1"],"version":"1"}"#),
            (6, r#"{"addr":[],"version":"1","manifest":1}"#),
            (7, r#"{"addr":["10.0.0.1:1"],"version":1,"manifest":1}"#),
        ] {
            assert_eq!(d.accept(write(seq, bad), 10), Err(Reason::Format), "{bad}");
        }
        let good = r#"{"addr":["10.0.0.1:1"],"version":"1","manifest":1}"#;
        assert!(d.accept(write(8, good), 10).is_ok());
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
        assert_eq!(d.accept(rec(&k, 257, "over", 20), 1), Err(Reason::Quota));
    }
}
