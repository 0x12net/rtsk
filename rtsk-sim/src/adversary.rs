//! A malicious member: a node core with its valid member key whose
//! messages the simulator taps (feature `adversary` of `rtsk-core`). The
//! core runs the honest protocol; the adversary rewrites what it sends,
//! remembers the queries it gets and injects frames of its own, each
//! choice drawn from its seed among the behaviors it was given. This is
//! the member of PROTOCOL.md, Sync attacks: it cannot forge records or
//! manifests, only lie, stall, flood and replay with its own sessions and
//! key.
use crate::{Event, Sim, key, rng::SimRng};
use rtsk_core::{
    consts::*,
    id::{Id, id},
    record::{Record, Write},
    tree::Path,
    wire::{Msg, Op},
};
use std::{collections::BTreeMap, net::SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behavior {
    /// NODE and FLAT replies with wrong hashes and versions.
    Lie,
    /// NODE and FLAT replies copied from the initiator's own tree:
    /// "equal", so that sync passes nothing on.
    Equal,
    /// Invented children and records in NODE and FLAT replies.
    Invent,
    /// Queries taken and never answered: the reply becomes a frame that
    /// fits no query, so the member's window still moves.
    Stall,
    /// ROOT with a made-up manifest serial and hash, or busy.
    Root,
    /// Own syncs that ask for invented vertices, repeated queries, OPEN
    /// floods and WANTs of whole authors.
    Flood,
    /// Records it sends replaced by old ones it held; old records of any
    /// author injected.
    Replay,
    /// Its topic and byte quotas filled.
    Quota,
    /// A `_sub` above SUB_MAX and a subscription that churns between
    /// none, everything and too many filters.
    Sub,
    /// INIT storms from its address and from spoofed ones, naming itself
    /// and other members.
    Init,
    /// Well-formed but wrong bodies of every type: REC with a bad
    /// signature or an outsider's record, FRAG, ACK, every SYNC op, RESP,
    /// CONF.
    Garbage,
}
pub const ALL: [Behavior; 11] = [
    Behavior::Lie,
    Behavior::Equal,
    Behavior::Invent,
    Behavior::Stall,
    Behavior::Root,
    Behavior::Flood,
    Behavior::Replay,
    Behavior::Quota,
    Behavior::Sub,
    Behavior::Init,
    Behavior::Garbage,
];
pub struct Adversary {
    pub behaviors: Vec<Behavior>,
    /// Its own writes (quota fill, `_sub` churn) go on; a scenario stops
    /// them to measure convergence.
    pub writes: bool,
    rng: SimRng,
    /// Queries of members by (member, msg_id).
    queries: BTreeMap<(Id, u32), Op>,
    /// Records it held, to replay.
    old: Vec<Record>,
    filled: bool,
    /// What it did, by kind.
    pub tally: BTreeMap<String, u64>,
}
impl Adversary {
    fn note(&mut self, what: impl Into<String>) {
        *self.tally.entry(what.into()).or_default() += 1
    }
    /// Each behavior with probability 2/3, at least one, from `seed`.
    pub fn seeded(seed: u64) -> Vec<Behavior> {
        let mut rng = SimRng::derive(seed, 7);
        let mut b: Vec<_> = ALL.into_iter().filter(|_| rng.chance(2. / 3.)).collect();
        if b.is_empty() {
            b.push(ALL[rng.range(0, ALL.len() as u64 - 1) as usize])
        }
        b
    }
    pub(crate) fn new(seed: u64, behaviors: &[Behavior]) -> Self {
        Self {
            behaviors: behaviors.to_vec(),
            writes: true,
            rng: SimRng::derive(seed, 1 << 40),
            queries: Default::default(),
            old: vec![],
            filled: false,
            tally: Default::default(),
        }
    }
    fn has(&self, b: Behavior) -> bool {
        self.behaviors.contains(&b)
    }
    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.rng.range(0, from.len() as u64 - 1) as usize]
    }
    fn hash(&mut self) -> Id {
        let mut h = [0; 16];
        h[..8].copy_from_slice(&self.rng.next_u64().to_be_bytes());
        h[8..].copy_from_slice(&self.rng.next_u64().to_be_bytes());
        h
    }
    /// A segment valid below the root (16 bytes) and below an author (a
    /// level).
    fn segment(&mut self) -> Vec<u8> {
        format!("zz{:014x}", self.rng.next_u64() >> 8).into_bytes()
    }
    fn heard(&mut self, list: Vec<(Id, Msg)>) {
        if self.queries.len() > 100_000 {
            self.queries.clear()
        }
        for (a, m) in list {
            if let Msg::Sync(n, 0, op) = m {
                self.queries.insert((a, n), op);
            }
        }
    }
}
/// The encoded size of a frame; the key does not change it.
fn size(m: &Msg) -> usize {
    m.encode([0; 16], [0; 4], 1, &[0; 32]).len()
}
/// A rewritten frame may grow up to the original size or MTU_MIN,
/// whichever is larger: it then fits every route the original fit.
fn fits(m: &Msg, limit: usize) -> bool {
    size(m) <= limit
}
impl Sim {
    /// Node i becomes a malicious member with these behaviors, from its
    /// next start on and now.
    pub fn corrupt(&mut self, i: usize, behaviors: &[Behavior]) {
        let seed = self.seed ^ (i as u64) << 48;
        self.slots[i].adversary = Some(Adversary::new(seed, behaviors));
        if let Some(n) = self.slots[i].node.as_mut() {
            n.tap()
        }
    }
    pub fn adversary(&mut self, i: usize) -> Option<&mut Adversary> {
        self.slots[i].adversary.as_mut()
    }
    fn index(&self, a: Id) -> Option<usize> {
        (self.slots.iter()).position(|s| s.node.as_ref().is_some_and(|n| n.db.own == a))
    }
    /// The messages node i held, rewritten and sent; whether any went.
    pub(crate) fn tamper(&mut self, i: usize) -> bool {
        let Some(mut adv) = self.slots[i].adversary.take() else {
            return false;
        };
        let node = self.slots[i].node.as_mut().unwrap();
        adv.heard(node.heard());
        let held = node.held();
        let any = !held.is_empty();
        for (to, peer, m) in held {
            let (m, extra) = self.rewrite(&mut adv, peer, m);
            let node = self.slots[i].node.as_mut().unwrap();
            node.emit(to, peer, m);
            for x in extra {
                node.inject(peer, x)
            }
        }
        self.slots[i].adversary = Some(adv);
        any
    }
    /// A message to `peer`: its replacement, which keeps its message ID,
    /// and messages to inject after it.
    fn rewrite(&self, adv: &mut Adversary, peer: Id, m: Msg) -> (Msg, Vec<Msg>) {
        let mut extra = vec![];
        let m = match m {
            Msg::Sync(n, q, op) if q != 0 => Msg::Sync(n, q, self.reply(adv, peer, q, op)),
            Msg::Sync(n, 0, op) if adv.has(Behavior::Flood) && adv.rng.chance(0.5) => {
                // The same query again (a repeated DESC is `sync`), or one
                // about an invented vertex in its place.
                adv.note("Flood");
                for _ in 0..adv.rng.range(1, 4) {
                    extra.push(Msg::Sync(0, 0, op.clone()))
                }
                if adv.rng.chance(0.5) {
                    let v = vec![adv.segment(), adv.segment()];
                    Msg::Sync(n, 0, Op::Desc(v, vec![]))
                } else {
                    Msg::Sync(n, 0, op)
                }
            }
            Msg::Rec(n, mut list) => {
                if adv.has(Behavior::Replay) && !adv.old.is_empty() && adv.rng.chance(0.3) {
                    let i = adv.rng.range(0, adv.old.len() as u64 - 1) as usize;
                    list = vec![adv.old[i].raw.to_vec()];
                    adv.note("Replay");
                } else if adv.has(Behavior::Garbage) && adv.rng.chance(0.05) {
                    // A bad signature.
                    adv.note("Garbage");
                    if let Some(b) = list[0].last_mut() {
                        *b ^= 1
                    }
                }
                Msg::Rec(n, list)
            }
            m => m,
        };
        (m, extra)
    }
    /// A reply of node i as responder to query `q` of `peer`.
    fn reply(&self, adv: &mut Adversary, peer: Id, q: u32, op: Op) -> Op {
        let limit = size(&Msg::Sync(1, q, op.clone())).max(MTU_MIN);
        let query = adv.queries.get(&(peer, q)).cloned();
        let choices: Vec<Behavior> = (adv.behaviors.iter().copied())
            .filter(|b| {
                matches!(
                    b,
                    Behavior::Lie
                        | Behavior::Equal
                        | Behavior::Invent
                        | Behavior::Stall
                        | Behavior::Root
                        | Behavior::Garbage
                )
            })
            .collect();
        // One reply in three stays honest.
        if choices.is_empty() || adv.rng.chance(1. / 3.) {
            return op;
        }
        let ok = |x: Op| fits(&Msg::Sync(1, q, x.clone()), limit).then_some(x);
        let choice = adv.pick(&choices);
        let out = match (choice, op.clone()) {
            (Behavior::Root, Op::Root(serial, h, _)) => {
                let serial = match adv.rng.range(0, 2) {
                    0 => serial + adv.rng.range(1, 100),
                    1 => serial.saturating_sub(1),
                    _ => serial,
                };
                let h = if adv.rng.chance(0.5) { adv.hash() } else { h };
                Some(Op::Root(serial, h, adv.rng.chance(0.3)))
            }
            (Behavior::Lie, Op::Node(more, own, mut children)) => {
                for c in &mut children {
                    if adv.rng.chance(0.5) {
                        c.1 = adv.hash()
                    }
                }
                let own = own.map(|(s, _)| (s + adv.rng.range(0, 3), adv.hash()));
                Some(Op::Node(more, own, children))
            }
            (Behavior::Lie, Op::Flat(mut list)) => {
                for e in &mut list {
                    if adv.rng.chance(0.5) {
                        e.1 += adv.rng.range(0, 5);
                        e.2 = adv.hash()
                    }
                }
                if !list.is_empty() && adv.rng.chance(0.3) {
                    list.remove(0);
                }
                Some(Op::Flat(list))
            }
            (Behavior::Invent, Op::Node(more, own, mut children)) => {
                let after = match &query {
                    Some(Op::Desc(_, after)) => after.clone(),
                    _ => vec![],
                };
                for _ in 0..adv.rng.range(1, 8) {
                    let mut c = children.clone();
                    c.push((adv.segment(), adv.hash()));
                    c.sort();
                    c.retain(|(s, _)| *s > after);
                    c.dedup_by(|a, b| a.0 == b.0);
                    if ok(Op::Node(more, own, c.clone())).is_none() {
                        break;
                    }
                    children = c
                }
                Some(Op::Node(more, own, children))
            }
            (Behavior::Invent, Op::Flat(mut list)) => {
                for _ in 0..adv.rng.range(1, 8) {
                    let rel = String::from_utf8(adv.segment()).unwrap();
                    let mut l = list.clone();
                    l.push((rel, adv.rng.range(1, 1 << 40), adv.hash()));
                    l.sort();
                    if ok(Op::Flat(l.clone())).is_none() {
                        break;
                    }
                    list = l
                }
                Some(Op::Flat(list))
            }
            (Behavior::Equal, op @ (Op::Node(..) | Op::Flat(_))) => {
                let Some(Op::Desc(v, after)) = query else {
                    return op;
                };
                self.index(peer)
                    .and_then(|j| ok(self.equal(j, &v, &after, &op)))
            }
            (Behavior::Stall, Op::Done) => Some(Op::Root(0, [0; 16], false)),
            (Behavior::Stall, _) => Some(Op::Done),
            (Behavior::Garbage, _) => Some(match adv.rng.range(0, 3) {
                0 => Op::Node(false, Some((1, adv.hash())), vec![]),
                1 => Op::Flat(vec![(String::new(), 1, adv.hash())]),
                2 => Op::Root(1, adv.hash(), false),
                _ => Op::Done,
            }),
            _ => None,
        };
        match out {
            Some(x) if x != op => {
                adv.note(format!("{choice:?}"));
                x
            }
            _ => op,
        }
    }
    /// The reply node j would give itself to DESC of `v` after `after`, in
    /// the form of `op`: it makes j find its own tree there.
    fn equal(&self, j: usize, v: &Path, after: &[u8], op: &Op) -> Op {
        let x = self.node(j).db.tree.get(v).cloned().unwrap_or_default();
        if matches!(op, Op::Flat(_)) && x.count <= FLAT_MAX {
            return Op::Flat(x.records());
        }
        let own = x.own.filter(|_| after.is_empty() && v.len() > 1);
        let mut children: Vec<_> = (x.children.iter())
            .filter(|(s, _)| s.as_slice() > after)
            .map(|(s, c)| (s.clone(), c.hash))
            .collect();
        let more = children.len() > 24;
        children.truncate(24);
        Op::Node(more, own, children)
    }
    /// The timed actions of a malicious node i, at each tick.
    pub(crate) fn attack(&mut self, i: usize) {
        let Some(mut adv) = self.slots[i].adversary.take() else {
            return;
        };
        if self.slots[i].node.is_some() {
            self.act_badly(&mut adv, i);
        }
        self.slots[i].adversary = Some(adv);
    }
    fn act_badly(&mut self, adv: &mut Adversary, i: usize) {
        let own = self.id(i);
        let peers: Vec<Id> = (self.node(i).db.members.keys())
            .filter(|a| **a != own)
            .copied()
            .collect();
        if peers.is_empty() {
            return;
        }
        let peer = adv.pick(&peers);
        let now = self.unix_ms(i) / 1000;
        // Records to replay: some of those it holds now.
        if adv.rng.chance(0.01) {
            let db = &self.node(i).db;
            // In hash order: the base's map iterates in a random order.
            let mut all: Vec<&Record> = db.records.values().collect();
            all.sort_by_key(|r| r.hash);
            for _ in 0..4.min(all.len()) {
                let r = all[adv.rng.range(0, all.len() as u64 - 1) as usize].clone();
                if adv.old.len() < 256 {
                    adv.old.push(r)
                } else {
                    let k = adv.rng.range(0, 255) as usize;
                    adv.old[k] = r
                }
            }
        }
        if adv.has(Behavior::Replay) && !adv.old.is_empty() && adv.rng.chance(0.02) {
            let k = adv.rng.range(0, adv.old.len() as u64 - 1) as usize;
            let r = adv.old[k].raw.to_vec();
            self.node_mut(i).inject(peer, Msg::Rec(0, vec![r]));
            adv.note("Replay");
        }
        if adv.has(Behavior::Quota) && adv.writes && !adv.filled && self.node(i).synced() {
            adv.filled = true;
            adv.note("Quota");
            let size = QUOTA_BYTES / QUOTA_TOPICS - 400;
            for k in 0.. {
                if self
                    .publish(i, i, &format!("fill/{k}"), &vec![k as u8; size], None)
                    .is_err()
                {
                    break;
                }
            }
        }
        if adv.has(Behavior::Sub) && adv.writes && adv.rng.chance(0.002) {
            adv.note("Sub");
            if adv.rng.chance(0.2) {
                // A `_sub` above SUB_MAX and SUB_FILTERS, signed by itself.
                let filters: Vec<String> = (0..400).map(|k| format!("+/huge/{k}")).collect();
                let value = serde_json::to_vec(&filters).unwrap();
                let db = &mut self.node_mut(i).db;
                let seq = db.next;
                if seq + 1 < db.bound {
                    db.next += 1;
                    let w = Write {
                        path: "_sub",
                        value: &value,
                        props: &[],
                        flags: 2,
                        expires: now + APP_TTL,
                    };
                    let r = Record::sign(&key(i), seq, w).unwrap();
                    for p in &peers {
                        self.node_mut(i)
                            .inject(*p, Msg::Rec(0, vec![r.raw.to_vec()]))
                    }
                }
            } else {
                let many: Vec<String> = (0..2 * SUB_FILTERS).map(|k| format!("+/c/{k}")).collect();
                let filters: Vec<&str> = match adv.rng.range(0, 2) {
                    0 => vec![],
                    1 => vec!["#"],
                    _ => many.iter().map(String::as_str).collect(),
                };
                self.subscribe(i, &filters)
            }
        }
        if adv.has(Behavior::Init) && adv.rng.chance(0.002) {
            adv.note("Init");
            self.init_storm(adv, i, &peers)
        }
        if adv.has(Behavior::Flood) && adv.rng.chance(0.01) {
            adv.note("Flood");
            let ops: Vec<Op> = match adv.rng.range(0, 3) {
                0 => (0..10).map(|_| Op::Open(1, [0; 16], false)).collect(),
                1 => vec![Op::Desc(vec![], vec![]); 20],
                2 => (0..30)
                    .map(|_| Op::Desc(vec![adv.segment(), adv.segment()], vec![]))
                    .collect(),
                _ => (0..3)
                    .map(|_| Op::Want(vec![adv.pick(&peers).to_vec()], true))
                    .collect(),
            };
            for op in ops {
                self.node_mut(i).inject(peer, Msg::Sync(0, 0, op))
            }
        }
        if adv.has(Behavior::Garbage) && adv.rng.chance(0.02) {
            adv.note("Garbage");
            self.garbage(adv, i, peer, now)
        }
        self.drain(i)
    }
    fn init_storm(&mut self, adv: &mut Adversary, i: usize, peers: &[Id]) {
        let n = self.slots.len();
        for _ in 0..100 {
            let j = adv.rng.range(0, n as u64 - 1) as usize;
            if j == i {
                continue;
            }
            let mut nonce = [0; 16];
            nonce.copy_from_slice(&adv.hash());
            if adv.rng.chance(0.5) {
                let b = Msg::Init(nonce).encode(self.id(i), [0; 4], 0, &[0; 32]);
                self.send(i, self.addr(j), b)
            } else {
                // Spoofed: another member's name from another address.
                let sender = adv.pick(peers);
                let src: SocketAddr = match self.index(adv.pick(peers)) {
                    Some(k) if adv.rng.chance(0.7) => self.addr(k),
                    _ => ([10, 9, 9, 9], 7400).into(),
                };
                let b = Msg::Init(nonce).encode(sender, [0; 4], 0, &[0; 32]);
                let at = self.now + adv.rng.range(1, 20);
                let to = self.addr(j);
                self.push(at, Event::Udp(src, j, to, b))
            }
        }
    }
    fn garbage(&mut self, adv: &mut Adversary, i: usize, peer: Id, now: u64) {
        let h = adv.hash();
        let w = Write {
            path: "garbage",
            value: b"x",
            props: &[],
            flags: 2,
            expires: now + APP_TTL,
        };
        let m = match adv.rng.range(0, 8) {
            0 => {
                // A record with a bad signature.
                let r = Record::sign(&key(i), 1, w).unwrap();
                let mut b = r.raw.to_vec();
                *b.last_mut().unwrap() ^= 1;
                Msg::Rec(0, vec![b])
            }
            // An outsider's record.
            1 => Msg::Rec(0, vec![Record::sign(&key(200), 1, w).unwrap().raw.to_vec()]),
            // A fragment that never completes, one with a wrong digest.
            2 => Msg::Frag(0, h, 4000, 0, vec![1; 400]),
            3 => Msg::Frag(0, h, 400, 0, vec![1; 400]),
            4 => Msg::Ack(
                vec![(adv.rng.range(1, 2000) as u32, adv.rng.range(1, 50) as u16)],
                adv.rng.range(0, INPUT_QUEUE as u64) as u16,
            ),
            5 => {
                // A reply that may or may not fit an open query.
                let q = adv.rng.range(1, 64) as u32;
                let op = match adv.rng.range(0, 3) {
                    0 => Op::Root(adv.rng.range(0, 5), h, adv.rng.chance(0.5)),
                    1 => Op::Node(adv.rng.chance(0.5), None, vec![(adv.segment(), adv.hash())]),
                    2 => Op::Flat(vec![(String::from_utf8(adv.segment()).unwrap(), 9, h)]),
                    _ => Op::Done,
                };
                Msg::Sync(0, q, op)
            }
            6 => Msg::Sync(0, 0, Op::Want(vec![adv.segment(), adv.segment()], true)),
            7 => Msg::Conf(adv.hash(), adv.hash()),
            _ => {
                // A RESP to no INIT, under the pair key.
                let k = rtsk_core::pair::shared(&key(i), &self.pub_key(peer)).unwrap();
                let key = rtsk_core::pair::key(&k, self.id(i), peer);
                let b = Msg::Resp(adv.hash(), adv.hash()).encode(self.id(i), [0; 4], 0, &key);
                if let Some(j) = self.index(peer) {
                    self.send(i, self.addr(j), b)
                }
                return;
            }
        };
        self.node_mut(i).inject(peer, m)
    }
    fn pub_key(&self, a: Id) -> ed25519_dalek::VerifyingKey {
        (0..self.slots.len())
            .map(|k| key(k).verifying_key())
            .find(|v| id(v.as_bytes()) == a)
            .unwrap()
    }
}
