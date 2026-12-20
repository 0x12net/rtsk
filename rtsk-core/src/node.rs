//! Event-driven replication. All time arguments are Unix milliseconds.
use crate::{
    consts::*,
    db::{Db, Status},
    frag::Assemblies,
    id::*,
    peer::Peer,
    record::*,
    wire::*,
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
pub struct Config {
    pub key: SigningKey,
    pub roots: Vec<String>,
    pub mtu: usize,
    pub epoch: u32,
    pub addrs: Vec<SocketAddr>,
    pub bootstrap: Vec<SocketAddr>,
    pub prefer: Vec<String>,
}
#[derive(Debug)]
pub enum Command {
    ReserveSeq(u64),
    SendUdp(SocketAddr, Vec<u8>),
    SaveManifest(Arc<[u8]>),
    Deliver(Record),
    Log(Value),
}
#[derive(Default)]
struct Pages {
    total: u8,
    received: BTreeSet<u8>,
    authors: BTreeSet<Id>,
}
struct Want {
    /// Highest sequence of a verified record of the author in this stream.
    ceiling: u64,
    peer: Id,
    author: Id,
    from: u64,
    last: u64,
    partial: BTreeSet<Id>,
}
pub struct Node {
    pub input_free: usize,
    pub db: Db,
    pub out: Vec<Command>,
    pub diag: BTreeMap<String, u64>,
    cfg: Config,
    peers: BTreeMap<Id, Peer>,
    assemblies: Assemblies,
    hints: BTreeMap<Id, SocketAddr>,
    routes: BTreeMap<Id, Vec<SocketAddr>>,
    bad: BTreeMap<SocketAddr, u64>,
    replies: BTreeMap<SocketAddr, u64>,
    /// The member whose datagram last passed the address checks per source.
    seen: BTreeMap<SocketAddr, Id>,
    start: u64,
    now: u64,
    node_due: u64,
    sum_due: u64,
    gc_due: u64,
    seed: u32,
    wants: BTreeMap<u32, Want>,
    serial: u32,
    w0: u64,
    /// Peers that answered the startup WANT for own records (D-12).
    asked: BTreeSet<Id>,
    /// MTUs advertised in members' statuses (D-14).
    mtus: BTreeMap<Id, usize>,
    /// Peers restarted since their last stored status: MTU unknown.
    restarted: BTreeSet<Id>,
    /// Peers sent the startup WANT; each gets it once per start.
    tried: BTreeSet<Id>,
    /// Own writes chain to the own mark only after the startup window (D-12).
    settled: bool,
    announced: bool,
    pending: BTreeSet<(Id, String)>,
    pages: BTreeMap<Id, Pages>,
    offers: BTreeMap<Id, BTreeMap<Id, u64>>,
    /// Per (peer, author), the mark of a refused DONE or of an offer whose
    /// WANT went unanswered. That offer is not requested from that peer again.
    refused: BTreeMap<(Id, Id), u64>,
    reserving: bool,
}
fn matches(ip: IpAddr, range: &str) -> bool {
    let Some((s, n)) = range.split_once('/') else {
        return false;
    };
    let Ok(bits) = n.parse::<u32>() else {
        return false;
    };
    match (ip, s.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(b))) => (u32::from(a) ^ u32::from(b)).leading_zeros() >= bits,
        (IpAddr::V6(a), Ok(IpAddr::V6(b))) => {
            (u128::from(a) ^ u128::from(b)).leading_zeros() >= bits
        }
        _ => false,
    }
}
impl Node {
    pub fn start(
        cfg: Config,
        manifest: &[u8],
        snapshot: &[u8],
        bound: u64,
        now: u64,
    ) -> Check<Self> {
        Self::start_stream(
            cfg,
            manifest,
            (!snapshot.is_empty()).then_some(snapshot),
            bound,
            now,
        )
    }
    pub fn start_stream(
        cfg: Config,
        manifest: &[u8],
        snapshot: Option<impl std::io::Read>,
        bound: u64,
        now: u64,
    ) -> Check<Self> {
        if !(MTU_MIN..=MTU_MAX).contains(&cfg.mtu) || cfg.addrs.is_empty() {
            return Err("config");
        }
        let own = id(cfg.key.verifying_key().as_bytes());
        let disk = Db::new(own, manifest, &cfg.roots);
        let has_snapshot = snapshot.is_some();
        let restored = snapshot
            .ok_or("absent")
            .and_then(|src| Db::decode_snapshot(own, src, &cfg.roots));
        let damaged = has_snapshot && restored.is_err();
        let mut db = match (restored, disk) {
            (Ok(mut d), Ok(f)) => {
                // Both files have already been authenticated against the startup roots.
                if f.signed.seq > d.signed.seq
                    || f.signed.seq == d.signed.seq && f.signed.hash < d.signed.hash
                {
                    d.manifest = f.manifest;
                    d.signed = f.signed;
                    d.refresh();
                }
                d
            }
            (Ok(d), _) | (_, Ok(d)) => d,
            _ => return Err("no valid manifest, run rtsk join"),
        };
        db.initialize_seq(bound, now);
        let mut n = Self {
            input_free: INPUT_QUEUE,
            w0: db.mark(own),
            db,
            seed: cfg.epoch,
            cfg,
            start: now,
            now,
            node_due: now,
            sum_due: now,
            gc_due: now + GC_PERIOD,
            peers: Default::default(),
            out: vec![],
            diag: Default::default(),
            assemblies: Default::default(),
            bad: Default::default(),
            hints: Default::default(),
            routes: Default::default(),
            replies: Default::default(),
            seen: Default::default(),
            serial: 0,
            asked: Default::default(),
            mtus: Default::default(),
            restarted: Default::default(),
            tried: Default::default(),
            settled: false,
            announced: false,
            wants: Default::default(),
            pending: Default::default(),
            pages: Default::default(),
            offers: Default::default(),
            refused: Default::default(),
            reserving: false,
        };
        if !n.db.active() {
            n.log("member", json!({"level":"error","reason":"not a member"}));
        }
        if damaged {
            n.log("snapshot", json!({"level":"error","reason":"corrupt"}))
        }
        if n.db.signed.raw.as_ref() != manifest {
            n.out.push(Command::SaveManifest(n.db.signed.raw.clone()))
        }
        // Pending requests can survive shutdown during START_WAIT. The applied table
        // and source properties determine which requests remain actionable.
        for (topic, r) in &n.db.records {
            if let Some((to, path)) = target(&r.path)
                && to == own
                && r.flags & 1 == 0
                && n.db
                    .applied
                    .get(&(r.author, path.into()))
                    .is_none_or(|v| *v < r.seq)
            {
                n.pending.insert(topic.clone());
            }
        }
        n.routes();
        n.reserve()?;
        Ok(n)
    }
    fn reserve(&mut self) -> Check<()> {
        if !self.reserving {
            self.out.push(Command::ReserveSeq(self.db.reserve()?));
            self.reserving = true
        }
        Ok(())
    }
    pub fn reserved(&mut self, now: u64, bound: u64) {
        self.now = now;
        if self.reserving && bound > self.db.next {
            self.db.bound = bound;
            self.reserving = false;
            if !self.announced {
                self.announced = true;
                self.announce();
                self.summaries()
            }
        }
    }
    pub fn snapshot(&self) -> Vec<u8> {
        self.db.snapshot()
    }
    pub fn assembly_bytes(&self) -> usize {
        self.assemblies.bytes()
    }
    pub fn queue_len(&self) -> usize {
        self.peers.values().map(Peer::pending).sum()
    }
    fn log(&mut self, event: &str, mut fields: Value) {
        fields["event"] = event.into();
        fields["t"] = self.now.into();
        self.out.push(Command::Log(fields))
    }
    fn count(&mut self, k: &str) {
        *self.diag.entry(k.to_string()).or_default() += 1
    }
    fn drop_event(&mut self, reason: &str) {
        self.count(&format!("drop.{reason}"));
        self.log("drop", json!({"reason":reason}))
    }
    pub fn status(&self, now: u64) -> Value {
        let down: Vec<_> = self
            .peers
            .iter()
            .filter(|(_, p)| p.down)
            .map(|(a, _)| hex(a))
            .take(NODE_DOWN)
            .collect();
        // Publish the preferred addresses within the status limit (D-05).
        let mut addr = self.cfg.addrs.clone();
        addr.sort_by_key(|x| {
            self.cfg
                .prefer
                .iter()
                .position(|p| matches(x.ip(), p))
                .unwrap_or(usize::MAX)
        });
        addr.truncate(NODE_ADDRS);
        json!({"addr":addr,"proto":PROTO,"version":env!("CARGO_PKG_VERSION"),"manifest":self.db.manifest.serial,"at":now/1000,"uptime":now.saturating_sub(self.start)/1000,"records":self.db.records.len(),"bytes":self.db.records.values().map(|r|r.raw.len()).sum::<usize>(),"members":self.db.members.len(),"mtu":self.cfg.mtu,"down":down,"diag":self.diag})
    }
    fn status_of(&self, a: Id) -> Option<Status> {
        // A status restored from an old snapshot skipped the limits (D-05).
        let v = self.db.get(a, "_node")?.value();
        if v.len() > NODE_MAX {
            return None;
        }
        serde_json::from_slice::<Status>(v)
            .ok()
            .filter(|s| s.addr.len() <= NODE_ADDRS)
    }
    /// The own status value, within NODE_MAX: counters go first if needed.
    fn status_value(&mut self) -> String {
        let mut v = self.status(self.now);
        if self.cfg.addrs.len() > NODE_ADDRS {
            let kept = v["addr"].clone();
            let left: Vec<_> = self
                .cfg
                .addrs
                .iter()
                .filter(|x| !kept.as_array().unwrap().contains(&json!(x)))
                .copied()
                .collect();
            self.log(
                "addr",
                json!({"level":"warn","reason":"more than 8 addresses, set prefer or advertise","dropped":left}),
            );
        }
        // The status must fit one REC at MTU_MIN so that any peer can take it
        // as address proof (D-13, D-14): the record adds 114 bytes plus the
        // path, the REC framing HEADER plus 12.
        let room = MTU_MIN - (HEADER + 12 + 114 + "_node".len());
        // Counters and down IDs are best effort: drop them one at a time.
        let mut data = v.to_string();
        while data.len() > room && v["diag"].as_object().is_some_and(|d| !d.is_empty()) {
            let d = v["diag"].as_object_mut().unwrap();
            let last = d.keys().next_back().unwrap().clone();
            d.remove(&last);
            data = v.to_string();
        }
        while data.len() > room && v["down"].as_array().is_some_and(|d| !d.is_empty()) {
            v["down"].as_array_mut().unwrap().pop();
            data = v.to_string();
        }
        let mut dropped = vec![];
        while data.len() > room && v["addr"].as_array().is_some_and(|a| a.len() > 1) {
            dropped.push(v["addr"].as_array_mut().unwrap().pop().unwrap());
            data = v.to_string();
        }
        if !dropped.is_empty() {
            self.log(
                "addr",
                json!({"level":"warn","reason":"status exceeds one datagram, set prefer or advertise","dropped":dropped}),
            );
        }
        data
    }
    /// Rebuild candidate addresses. Each address belongs to one member (D-04):
    /// manifest entries and own endpoints are fixed; a status address goes to
    /// its only claimant, else to the member last heard from it, else to its
    /// previous holder, else to nobody until one member proves it.
    fn routes(&mut self) {
        let old = std::mem::take(&mut self.routes);
        let mut fixed: BTreeMap<SocketAddr, Id> = BTreeMap::new();
        for (&a, m) in &self.db.members {
            for x in &m.addr {
                fixed.entry(*x).or_insert(a);
            }
        }
        for x in &self.cfg.addrs {
            fixed.insert(*x, self.db.own);
        }
        let statuses: Vec<_> = self
            .db
            .members
            .keys()
            .map(|&a| (a, self.status_of(a)))
            .collect();
        self.mtus = statuses
            .iter()
            .filter_map(|(a, s)| Some((*a, s.as_ref()?.mtu.as_u64()? as usize)))
            .filter(|(_, m)| (MTU_MIN..=MTU_MAX).contains(m))
            .collect();
        let status: BTreeMap<Id, Vec<SocketAddr>> = statuses
            .into_iter()
            .map(|(a, s)| (a, s.map(|s| s.addr).unwrap_or_default()))
            .collect();
        let mut claims: BTreeMap<SocketAddr, Vec<Id>> = BTreeMap::new();
        for (&a, list) in &status {
            for x in list {
                claims.entry(*x).or_default().push(a);
            }
        }
        let holder = |x: &SocketAddr| -> Option<Id> {
            if let Some(&o) = fixed.get(x) {
                return Some(o);
            }
            let c = &claims[x];
            if let [only] = c[..] {
                return Some(only);
            }
            if let Some(s) = self.seen.get(x).filter(|s| c.contains(s)) {
                return Some(*s);
            }
            let held: Vec<_> = c
                .iter()
                .filter(|b| old.get(*b).is_some_and(|l| l.contains(x)))
                .collect();
            if let [only] = held[..] {
                return Some(*only);
            }
            None
        };
        for (&a, m) in &self.db.members {
            let mut list: Vec<SocketAddr> = status[&a]
                .iter()
                .filter(|x| holder(x) == Some(a))
                .copied()
                .collect();
            list.extend(m.addr.iter().filter(|x| fixed[*x] == a));
            if a == self.db.own {
                list.extend(&self.cfg.addrs)
            }
            list.sort_by_key(|x| {
                self.cfg
                    .prefer
                    .iter()
                    .position(|p| matches(x.ip(), p))
                    .unwrap_or(usize::MAX)
            });
            let mut unique = BTreeSet::new();
            list.retain(|x| unique.insert(*x));
            self.routes.insert(a, list);
        }
        let bootstrap = &self.cfg.bootstrap;
        self.seen.retain(|x, _| {
            claims.contains_key(x) || fixed.contains_key(x) || bootstrap.contains(x)
        });
    }
    fn addr(&self, a: Id) -> Option<SocketAddr> {
        let list = self.routes.get(&a)?;
        if list.is_empty() {
            return self.hints.get(&a).copied();
        }
        list.iter()
            .find(|x| self.bad.get(x).is_none_or(|t| *t <= self.now))
            .copied()
            .or_else(|| list.get(self.seed as usize % list.len().max(1)).copied())
    }
    /// The largest datagram for peer `a`: the smaller of both MTUs, MTU_MIN
    /// while its status names none (D-14).
    /// A peer that restarted may have lowered its MTU: before its first
    /// datagram and until its next status is stored it gets MTU_MIN.
    fn mtu(&self, a: Id) -> usize {
        if self.restarted.contains(&a) || self.peers.get(&a).is_none_or(|p| p.epoch.is_none()) {
            return MTU_MIN;
        }
        self.mtus
            .get(&a)
            .map_or(MTU_MIN, |m| (*m).min(self.cfg.mtu))
    }
    fn send(&mut self, to: SocketAddr, m: Msg) {
        let b = m.encode(self.db.own, self.cfg.epoch);
        self.log("send", json!({"peer":to,"msg_id":m.number(),"type":b[1]}));
        self.out.push(Command::SendUdp(to, b))
    }
    /// Send outside a peer queue, to an endpoint whose MTU is not known.
    fn direct(&mut self, to: SocketAddr, r: &Record) {
        if r.raw.len() + HEADER + 12 <= MTU_MIN {
            self.send(to, Msg::Rec(0, 0, vec![r.raw.to_vec()]))
        } else {
            let size = MTU_MIN - FRAG_HEADER;
            for (i, b) in r.raw.chunks(size).enumerate() {
                self.send(
                    to,
                    Msg::Frag(
                        0,
                        0,
                        r.hash,
                        r.raw.len() as u32,
                        (i * size) as u32,
                        b.to_vec(),
                    ),
                )
            }
        }
    }
    fn peers(&self) -> Vec<Id> {
        self.db
            .members
            .keys()
            .filter(|a| **a != self.db.own)
            .copied()
            .collect()
    }
    fn flush(&mut self, a: Id) {
        let Some(to) = self.addr(a) else { return };
        let mtu = self.mtu(a);
        let Some(p) = self.peers.get_mut(&a) else {
            return;
        };
        if p.down {
            return;
        }
        let ack = p.ack(self.now, self.input_free.min(INPUT_QUEUE) as u16);
        let list = p.poll(self.now, mtu);
        if p.down {
            self.bad.insert(to, self.now + ADDR_RETRY);
            self.wants.retain(|_, v| v.peer != a);
            self.pages.remove(&a);
            self.offers.remove(&a);
            self.refused.retain(|(p, _), _| *p != a);
            self.log("down", json!({"peer":hex(&a)}))
        }
        if let Some(m) = ack {
            self.send(to, m)
        }
        for (m, retry) in list {
            if retry {
                self.count("retx");
                self.log("retx", json!({"peer":hex(&a),"msg_id":m.number()}))
            }
            self.send(to, m)
        }
    }
    fn broadcast(&mut self, r: &Record) {
        for a in self.peers() {
            if self.addr(a).is_some() {
                let p = self.peers.entry(a).or_default();
                p.prune(&self.db);
                p.enqueue(r.clone(), 0);
                self.flush(a)
            }
        }
    }
    fn announce(&mut self) {
        if !self.db.active() {
            return;
        }
        let data = self.status_value();
        let result = self.write(Write {
            path: "_node",
            value: data.as_bytes(),
            expires: self.now / 1000 + APP_TTL,
            props: &[],
            flags: 2,
        });
        if let Err(e) = &result {
            self.log("status", json!({"level":"error","reason":e}));
        }
        if let Ok(r) = result {
            self.node_due = self.now + NODE_PERIOD;
            for addr in self.cfg.bootstrap.clone() {
                if !self.routes.values().any(|v| v.contains(&addr)) {
                    self.direct(addr, &r)
                }
            }
        }
    }
    pub fn addrs(&mut self, now: u64, addrs: Vec<SocketAddr>) {
        self.now = now;
        if !addrs.is_empty() && self.cfg.addrs != addrs {
            self.cfg.addrs = addrs;
            self.announce()
        }
    }
    fn write(&mut self, w: Write<'_>) -> Check<Record> {
        if !self.db.active() {
            return Err("member");
        }
        if self.db.next >= self.db.bound {
            self.reserve()?;
            return Err("quota");
        }
        let a = self.db.own;
        // Until the startup window closes a restored snapshot may lack own
        // records that some peers also lack. Chaining to the old mark would
        // carry those peers over the gap (D-12), so link only to seq - 1.
        let prev = if self.settled {
            self.db
                .index
                .get(&a)
                .and_then(|m| m.last_key_value())
                .map_or(0, |(s, _)| *s)
                .max(self.db.mark(a))
        } else {
            self.db.next.saturating_sub(1)
        };
        let r = Record::sign(&self.cfg.key, self.db.next, prev, w)?;
        let old_mark = self.db.mark(a);
        self.db.accept(r.clone(), self.now / 1000)?;
        if self.db.mark(a) != old_mark {
            self.log(
                "w",
                json!({"author":hex(&a),"from":old_mark,"to":self.db.mark(a)}),
            )
        }
        self.db.next += 1;
        if self.db.next >= self.db.bound.saturating_sub(32) {
            self.reserve()?
        }
        self.stored(&r);
        self.broadcast(&r);
        Ok(r)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        &mut self,
        now: u64,
        target: Id,
        path: &str,
        value: &[u8],
        props: &[u8],
        retain: bool,
        ttl: Option<u32>,
    ) -> Check<()> {
        self.now = now;
        if !self.db.active() || !self.db.members.contains_key(&target) {
            return Err("member");
        }
        if !valid_path(path, false) || source(props)?.is_some() {
            return Err("format");
        }
        // A remote writer appends a source TLV (header, author and sequence).
        if target != self.db.own && props.len() > PROPS_MAX - 27 {
            return Err("props");
        }
        let path = if target == self.db.own {
            path.into()
        } else {
            format!("_to/{}/{path}", hex(&target))
        };
        let delete = retain && value.is_empty();
        let ttl = if delete {
            APP_TTL
        } else {
            ttl.map_or(APP_TTL, u64::from).min(TTL_MAX)
        };
        // Never pass an already expired local write to the receive path.
        // That path advances the watermark even for expired signed records.
        if ttl == 0 {
            return Err("expired");
        }
        let result = self.write(Write {
            path: &path,
            value,
            props,
            flags: if delete {
                3
            } else if retain {
                2
            } else {
                0
            },
            expires: now / 1000 + ttl,
        });
        if let Err(e) = result {
            self.drop_event(e)
        }
        result.map(|_| ())
    }
    fn stored(&mut self, r: &Record) {
        self.log(
            "store",
            json!({"author":hex(&r.author),"seq":r.seq,"path":r.path}),
        );
        if r.path == "_node" {
            self.restarted.remove(&r.author);
            self.routes();
            if let Some(list) = self.routes.get(&r.author) {
                for x in list {
                    self.bad.remove(x);
                }
            }
        }
        self.out.push(Command::Deliver(r.clone()));
        if let Some((to, _)) = target(&r.path)
            && to == self.db.own
            && r.flags & 1 == 0
        {
            self.pending.insert((r.author, r.path.clone()));
            self.apply()
        }
    }
    pub fn load(&mut self, now: u64, bytes: &[u8]) -> Check<()> {
        self.now = now;
        Record::parse(bytes)
            .and_then(|r| self.install(r))
            .inspect_err(|e| self.drop_event(e))
    }
    fn install(&mut self, r: Record) -> Check<()> {
        let old = self.routes.clone();
        self.db.install(r.clone())?;
        if !self.db.active() {
            for (id, list) in &old {
                if let Some(x) = list.first() {
                    self.hints.insert(*id, *x);
                }
            }
        }
        self.out.push(Command::SaveManifest(r.raw.clone()));
        self.log(
            "manifest",
            json!({"level":"info","network":self.db.manifest.network,"serial":r.seq}),
        );
        for (a, v) in old {
            if !self.db.members.contains_key(&a) {
                if a != self.db.own
                    && let Some(&addr) = v.first()
                {
                    self.direct(addr, &r)
                }
                self.peers.remove(&a);
                self.assemblies.clear(a);
                self.pages.remove(&a);
                self.offers.remove(&a);
                self.refused.retain(|(p, _), _| *p != a);
            }
        }
        self.hints.retain(|id, _| self.db.members.contains_key(id));
        self.wants.clear();
        self.pages.clear();
        self.offers.clear();
        self.refused.clear();
        self.routes();
        if self.db.active() {
            self.broadcast(&r);
            self.announce();
            self.summaries()
        } else {
            self.log("member", json!({"level":"error","reason":"not a member"}));
            self.peers.clear();
            self.pending.clear();
            self.assemblies = Default::default()
        }
        Ok(())
    }
    pub fn digest(&self) -> Id {
        let mut h = blake3::Hasher::new();
        for (a, w) in &self.db.marks {
            h.update(a);
            h.update(&w.to_be_bytes());
        }
        h.finalize().as_bytes()[..16].try_into().unwrap()
    }
    fn summaries(&mut self) {
        self.seed = self.seed.wrapping_mul(1664525).wrapping_add(1013904223);
        self.sum_due =
            self.now + SUM_PERIOD * 4 / 5 + u64::from(self.seed) % (SUM_PERIOD * 2 / 5 + 1);
        let digest = self.digest();
        let mut to: BTreeSet<_> = self
            .peers()
            .into_iter()
            .filter_map(|a| self.addr(a))
            .collect();
        to.extend(&self.cfg.bootstrap);
        self.log("sum", json!({}));
        for x in to {
            self.send(x, Msg::Sum(digest))
        }
    }
    fn full(&mut self, to: SocketAddr, mtu: usize) {
        let marks: Vec<_> = self.db.marks.iter().map(|(a, w)| (*a, *w)).collect();
        let cap = (mtu - HEADER - 2) / 24;
        for (i, b) in marks.chunks(cap).enumerate() {
            self.send(
                to,
                Msg::Full(i as u8, marks.len().div_ceil(cap) as u8, b.to_vec()),
            )
        }
    }
    /// The highest sequence of `a` that a signature establishes locally. A
    /// root's marks are manifest serials, which never exceed the installed one.
    fn verified(&self, a: Id) -> u64 {
        if self.root(a) {
            // Another root's last manifest precedes the installed serial.
            let serial = if a == self.db.signed.author {
                self.db.signed.seq
            } else {
                self.db.signed.seq.saturating_sub(1)
            };
            return serial.max(self.db.mark(a));
        }
        self.db.mark(a).max(
            self.db
                .index
                .get(&a)
                .and_then(|idx| idx.last_key_value())
                .map_or(0, |(n, _)| *n),
        )
    }
    fn root(&self, a: Id) -> bool {
        self.db
            .manifest
            .root_keys
            .iter()
            .any(|k| unhex(k).is_ok_and(|b| id(&b) == a))
    }
    fn request(&mut self) {
        self.recover();
        let mut options = BTreeMap::new();
        for (&peer, marks) in &self.offers {
            if self.peers.get(&peer).is_some_and(|p| p.down) {
                continue;
            }
            // An unmeasured peer ranks after every measured one (D-09).
            let srtt = self
                .peers
                .get(&peer)
                .map(|p| p.srtt)
                .filter(|s| *s > 0)
                .unwrap_or(u64::MAX);
            for (&a, &w) in marks {
                let root = self.root(a);
                if !root && (!self.db.active() || !self.db.members.contains_key(&a)) {
                    continue;
                }
                if self.addr(peer).is_none()
                    || w <= self.db.mark(a)
                    || self
                        .refused
                        .get(&(peer, a))
                        .is_some_and(|&t| w <= t && t > self.verified(a))
                    || self.wants.values().any(|x| x.author == a)
                {
                    continue;
                }
                let order = (!root, a);
                let best = options.entry(order).or_insert((srtt, peer));
                *best = (*best).min((srtt, peer))
            }
        }
        for ((_, a), (_, peer)) in options {
            if self.wants.len() >= WANT_PARALLEL {
                break;
            }
            self.want(peer, a, self.db.mark(a))
        }
    }
    /// During the startup window ask every reachable member for the own
    /// records it holds above the startup watermark, including those above
    /// its mark for this node (D-12).
    fn recover(&mut self) {
        if self.settled || !self.db.active() {
            return;
        }
        let own = self.db.own;
        let mut peers: Vec<_> = self
            .db
            .members
            .keys()
            .filter(|&&p| {
                p != own
                    && !self.tried.contains(&p)
                    && self.addr(p).is_some()
                    && !self.peers.get(&p).is_some_and(|x| x.down)
            })
            .map(|&p| {
                let srtt = self.peers.get(&p).map(|x| x.srtt).filter(|s| *s > 0);
                (srtt.unwrap_or(u64::MAX), p)
            })
            .collect();
        peers.sort();
        for (_, p) in peers {
            if self.wants.len() >= WANT_PARALLEL {
                break;
            }
            self.tried.insert(p);
            self.want(p, own, self.w0)
        }
    }
    fn want(&mut self, peer: Id, a: Id, from: u64) {
        let Some(to) = self.addr(peer) else { return };
        self.serial = self.serial.wrapping_add(1).max(1);
        let w = self.serial;
        self.wants.insert(
            w,
            Want {
                ceiling: 0,
                peer,
                author: a,
                from,
                last: self.now,
                partial: Default::default(),
            },
        );
        self.log(
            "want",
            json!({"want_id":w,"author":hex(&a),"from":from,"peer":hex(&peer)}),
        );
        self.send(to, Msg::Want(w, a, from))
    }
    fn answer(&mut self, peer: Id, w: u32, a: Id, from: u64) {
        let mut to = self.db.mark(a);
        // The author recovering its own records gets every record held
        // above from, also above the mark, and always a DONE (D-12).
        let own = a == peer;
        if own {
            if from == u64::MAX {
                return;
            }
            to = to.max(from)
        } else if to <= from {
            return;
        }
        let top = if own { u64::MAX } else { to };
        let p = self.peers.entry(peer).or_default();
        if !p.can_stream(w) {
            return;
        }
        if a == self.db.signed.author {
            p.enqueue(self.db.signed.clone(), w)
        } else if let Some(idx) = self.db.index.get(&a) {
            for (_, path) in idx.range(from + 1..=top) {
                p.enqueue(self.db.get(a, path).unwrap().clone(), w)
            }
        }
        p.finish(w, a, from, to)
    }
    fn done(&mut self, peer: Id, w: u32, a: Id, from: u64, to: u64) -> Check<()> {
        let stream = self.wants.get(&w).ok_or("stream")?;
        if stream.author != a
            || stream.peer != peer
            || stream.from != from
            || !stream.partial.is_empty()
            || self.db.mark(a) < from
            || to < from
        {
            return Err("stream");
        }
        if to > stream.ceiling.max(self.verified(a)) {
            return Err("unverified");
        }
        self.wants.remove(&w);
        if a == self.db.own {
            self.asked.insert(peer);
            self.db.next = self.db.next.max(to.saturating_add(1));
            if self.db.next >= self.db.bound {
                self.reserve()?
            }
        }
        // Inside the startup window only settle raises the own mark: a DONE
        // could otherwise carry it over a tail another peer still holds.
        let old_mark = self.db.mark(a);
        if a != self.db.own || self.settled {
            self.db.advance(a, to);
        }
        if self.db.mark(a) != old_mark {
            self.log(
                "w",
                json!({"author":hex(&a),"from":old_mark,"to":self.db.mark(a)}),
            )
        }
        self.log(
            "done",
            json!({"want_id":w,"author":hex(&a),"from":from,"to":to}),
        );
        self.settle();
        self.apply();
        self.request();
        Ok(())
    }
    fn ingest(&mut self, peer: Id, n: u32, w: u32, bytes: &[u8]) -> Check<()> {
        let r = Record::parse(bytes)?;
        if w != 0 {
            let s = self.wants.get_mut(&w).ok_or("stream")?;
            if s.peer != peer || s.author != r.author || r.seq <= s.from {
                return Err("stream");
            }
            s.last = self.now;
        }
        if r.path == "_manifest" {
            return self.install(r);
        }
        if n == 0 && (r.path != "_node" || r.author != peer) {
            return Err("format");
        }
        let a = r.author;
        let before = self.db.mark(a);
        let clones = self.db.clones;
        let result = self.db.accept(r.clone(), self.now / 1000);
        // Only signed records raise the bound for DONE. The responder's
        // summary and DONE are not evidence (D-03).
        if matches!(result, Ok(()) | Err("expired" | "stale" | "dup"))
            && let Some(stream) = self.wants.get_mut(&w)
        {
            stream.ceiling = stream.ceiling.max(r.seq);
        }
        if self.db.clones > clones
            || a == self.db.own
                && r.seq >= self.db.next
                && matches!(result, Ok(()) | Err("expired" | "stale" | "dup"))
        {
            self.count("clone");
            self.log(
                "clone",
                json!({"author":hex(&a),"seq":r.seq,"level":"error"}),
            );
            if a == self.db.own {
                self.db.next = self.db.next.max(r.seq.saturating_add(1));
                if self.db.next >= self.db.bound {
                    self.reserve()?
                }
            }
        }
        if self.db.mark(a) != before {
            self.log(
                "w",
                json!({"author":hex(&a),"from":before,"to":self.db.mark(a)}),
            )
        }
        if result.is_ok() {
            self.stored(&r)
        }
        result
    }
    fn data(&mut self, a: Id, m: &Msg) -> Check<()> {
        let (n, w, list) = match m {
            Msg::Rec(n, w, l) => (*n, *w, l.clone()),
            Msg::Frag(n, w, h, ..) => {
                if *w != 0 {
                    let s = self
                        .wants
                        .get_mut(w)
                        .filter(|s| s.peer == a)
                        .ok_or("stream")?;
                    s.partial.insert(*h);
                    if s.partial.len() > REASSEMBLY_PER_PEER {
                        self.wants.remove(w);
                        return Err("reassembly");
                    }
                    s.last = self.now;
                }
                let Some(b) = self.assemblies.push(a, self.now, m).inspect_err(|_| {
                    self.wants.remove(w);
                })?
                else {
                    return Ok(());
                };
                if let Some(s) = self.wants.get_mut(w) {
                    s.partial.remove(h);
                }
                (*n, *w, vec![b])
            }
            _ => return Err("format"),
        };
        for b in list {
            if let Err(e) = self.ingest(a, n, w, &b) {
                self.drop_event(e);
                if !matches!(e, "expired" | "stale" | "dup") {
                    self.wants.remove(&w);
                }
            }
        }
        Ok(())
    }
    fn new_address(&self, from: SocketAddr, a: Id, m: &Msg) -> bool {
        let Msg::Rec(_, 0, list) = m else {
            return false;
        };
        if list.len() != 1 {
            return false;
        }
        let Ok(r) = Record::parse(&list[0]) else {
            return false;
        };
        if r.path != "_node" || r.value().len() > NODE_MAX {
            return false;
        }
        let Ok(s) = serde_json::from_slice::<Status>(r.value()) else {
            return false;
        };
        let now = self.now / 1000;
        r.path == "_node"
            && s.addr.len() <= NODE_ADDRS
            && r.author == a
            && r.expires > now
            && r.expires <= now + TTL_MAX + CLOCK_SKEW
            && s.at <= now + CLOCK_SKEW
            && s.addr.contains(&from)
            && s.addr.iter().all(|x| !x.ip().is_unspecified())
            && self.db.index.get(&a).and_then(|i| i.get(&r.seq)).is_none()
            && self.db.get(a, "_node").is_none_or(|o| o.seq < r.seq)
            && r.verify(&unhex(&self.db.members[&a].key).unwrap())
    }
    pub fn udp(&mut self, now: u64, from: SocketAddr, b: &[u8]) {
        self.now = now;
        if let Err(reason) = self.handle(from, b) {
            self.drop_event(reason)
        }
    }
    fn handle(&mut self, from: SocketAddr, b: &[u8]) -> Check<()> {
        let (a, epoch, m) = Msg::parse(b, MTU_MAX)?;
        if a == self.db.own {
            return Err("addr");
        }
        if !self.db.members.contains_key(&a) {
            if self.db.active()
                && self.replies.get(&from).is_none_or(|&t| t <= self.now)
                && self.replies.len() < INPUT_QUEUE
            {
                self.replies.insert(from, self.now + MANIFEST_REPLY);
                self.direct(from, &self.db.signed.clone())
            }
            return Err("member");
        }
        // A signed status sent from an address proves it, since the overlay
        // authenticates sources. A proof takes an address from a claim that
        // only another status makes; manifest entries and own endpoints stay.
        let fixed = self.cfg.addrs.contains(&from)
            || self
                .db
                .members
                .iter()
                .any(|(o, m)| *o != a && m.addr.contains(&from));
        let held = self
            .routes
            .iter()
            .any(|(other, v)| *other != a && v.contains(&from));
        if fixed {
            return Err("addr");
        }
        let list = &self.routes[&a];
        let known = list.contains(&from) || list.is_empty() && self.cfg.bootstrap.contains(&from);
        // A status address that nobody holds is accepted from its claimant.
        let claimed = !held && !known && self.status_of(a).is_some_and(|s| s.addr.contains(&from));
        let proof = (held || !known && !claimed) && self.new_address(from, a, &m);
        if held && !proof || !(known || claimed || proof) {
            return Err("addr");
        }
        let list = &self.routes[&a];
        if list.is_empty() && self.cfg.bootstrap.contains(&from) {
            self.hints.insert(a, from);
        }
        // Proof for a contested address; storing the status rebuilds routes.
        self.seen.insert(from, a);
        self.log("recv", json!({"peer":hex(&a),"msg_id":m.number()}));
        if !self.db.active()
            && !matches!(
                m,
                Msg::Rec(..) | Msg::Frag(..) | Msg::Full(..) | Msg::Done(..)
            )
        {
            return Err("member");
        }
        let p = self.peers.entry(a).or_default();
        let up = p.down;
        // A first contact or a new epoch may come with a lower MTU (D-14).
        if p.epoch != Some(epoch) {
            self.restarted.insert(a);
        }
        if p.epoch.is_some_and(|e| e != epoch) {
            *p = Peer::default();
            self.assemblies.clear(a);
            self.wants.retain(|_, s| s.peer != a);
            self.pages.remove(&a);
            self.offers.remove(&a);
            self.refused.retain(|(p, _), _| *p != a);
        }
        p.epoch = Some(epoch);
        p.down = false;
        let fresh = if let Some(n) = m.number() {
            p.receive(n, self.now)?
        } else {
            true
        };
        if up {
            self.refused.retain(|(p, _), _| *p != a);
            self.log("up", json!({"peer":hex(&a)}));
            self.send(from, Msg::Sum(self.digest()))
        }
        if fresh {
            match m {
                Msg::Rec(..) | Msg::Frag(..) => self.data(a, &m)?,
                Msg::Ack(ids, c) => self
                    .peers
                    .get_mut(&a)
                    .unwrap()
                    .acknowledged(self.now, &ids, c),
                Msg::Sum(h) => {
                    if h != self.digest() {
                        self.full(from, self.mtu(a))
                    }
                }
                Msg::Full(page, total, pairs) => {
                    let mut pages = self.pages.remove(&a).unwrap_or_default();
                    if pages.total != total || pages.received.contains(&page) {
                        pages = Pages {
                            total,
                            ..Default::default()
                        };
                    }
                    pages.received.insert(page);
                    for (author, w) in pairs {
                        if w < u64::MAX
                            && (self.db.members.contains_key(&author) || self.root(author))
                        {
                            pages.authors.insert(author);
                            self.offers.entry(a).or_default().insert(author, w);
                        }
                    }
                    if pages.received.len() == total as usize {
                        self.offers
                            .entry(a)
                            .or_default()
                            .retain(|id, _| pages.authors.contains(id));
                    } else {
                        self.pages.insert(a, pages);
                    }
                    self.request()
                }
                Msg::Want(w, author, f) => self.answer(a, w, author, f),
                Msg::Done(_, w, author, f, t) => {
                    if let Err(e) = self.done(a, w, author, f, t) {
                        // A refused DONE ends the stream so another peer can
                        // answer. The same offer from this peer is not
                        // requested again until a signed record covers it.
                        if self.wants.get(&w).is_some_and(|s| s.peer == a) {
                            self.wants.remove(&w);
                            if e == "unverified" {
                                self.refused.insert((a, author), t);
                            }
                            self.request();
                        }
                        self.flush(a);
                        return Err(e);
                    }
                }
            }
        }
        self.flush(a);
        Ok(())
    }
    /// Close the startup window once every reachable member has answered
    /// the own WANT or START_WAIT has elapsed: raise the own mark over the
    /// own records held. Peers then catch up by WANT.
    fn settle(&mut self) {
        if self.settled {
            return;
        }
        let own = self.db.own;
        let waiting = self.db.members.keys().any(|&p| {
            p != own
                && !self.asked.contains(&p)
                && self.addr(p).is_some()
                && !self.peers.get(&p).is_some_and(|x| x.down)
        });
        if waiting && self.now < self.start + START_WAIT {
            return;
        }
        self.settled = true;
        let top = self
            .db
            .index
            .get(&own)
            .and_then(|m| m.last_key_value())
            .map_or(0, |(s, _)| *s);
        let old_mark = self.db.mark(own);
        if top > old_mark {
            self.db.advance(own, top);
            self.log(
                "w",
                json!({"author":hex(&own),"from":old_mark,"to":self.db.mark(own)}),
            )
        }
    }
    fn apply(&mut self) {
        if !self.settled {
            return;
        }
        for topic in std::mem::take(&mut self.pending) {
            let Some(r) = self.db.records.get(&topic).cloned() else {
                continue;
            };
            if r.flags & 1 != 0 || r.expires <= self.now / 1000 {
                continue;
            }
            let Some((_, path)) = target(&r.path) else {
                continue;
            };
            let t = (r.author, path.to_string());
            if self.db.applied.get(&t).is_some_and(|s| *s >= r.seq) {
                continue;
            }
            // Keep one quota of live requests and one of out-of-order decisions.
            // Never evict replay protection to make room while a gap persists.
            if !self.db.applied.contains_key(&t)
                && self
                    .db
                    .applied
                    .range((r.author, String::new())..)
                    .take_while(|((a, _), _)| *a == r.author)
                    .nth(2 * QUOTA_TOPICS - 1)
                    .is_some()
            {
                self.pending.insert(topic);
                continue;
            }
            let allowed = self.db.members[&self.db.own].allows(&self.db.members[&r.author], path);
            if !allowed {
                self.db.applied.insert(t, r.seq);
                self.count("to.denied.acl");
                self.count("to.denied");
                self.log(
                    "denied",
                    json!({"author":hex(&r.author),"seq":r.seq,"path":path}),
                );
                continue;
            }
            let mut props = r.props().to_vec();
            props.extend([6, 0, 24]);
            props.extend(r.author);
            props.extend(r.seq.to_be_bytes());
            let waiting_for_seq = self.db.next >= self.db.bound;
            match self.write(Write {
                path,
                value: r.value(),
                props: &props,
                flags: r.flags,
                expires: r.expires,
            }) {
                Ok(_) => self.log(
                    "apply",
                    json!({"author":hex(&r.author),"seq":r.seq,"path":path}),
                ),
                Err(e) => {
                    self.drop_event(e);
                    if waiting_for_seq && self.reserving {
                        self.pending.insert(topic);
                    } else {
                        // A terminal failure must stay terminal after a restart.
                        self.db.applied.insert(t, r.seq);
                        self.count(&format!("to.denied.{e}"));
                        self.count("to.denied");
                        self.log(
                            "denied",
                            json!({"author":hex(&r.author),"seq":r.seq,"path":path,"reason":e}),
                        );
                    }
                }
            }
        }
    }
    pub fn tick(&mut self, now: u64) {
        self.now = now;
        if now >= self.gc_due {
            self.gc_due = now + GC_PERIOD;
            self.replies.retain(|_, t| *t > now);
            self.bad.retain(|_, t| *t > now);
            for (path, s) in self.db.gc(now / 1000) {
                if self
                    .write(Write {
                        path: &path,
                        value: &[],
                        props: &[],
                        flags: 3,
                        expires: now / 1000 + APP_TTL,
                    })
                    .is_ok()
                {
                    self.db.shadow.insert(path, s);
                }
            }
            self.routes();
        }
        self.recover();
        self.settle();
        self.apply();
        self.assemblies.expire(now);
        let idle: Vec<_> = self
            .wants
            .iter()
            .filter(|(_, w)| now.saturating_sub(w.last) >= WANT_TIMEOUT)
            .map(|(id, w)| (*id, w.peer, w.author))
            .collect();
        for (id, peer, author) in idle {
            self.wants.remove(&id);
            if author == self.db.own {
                self.asked.insert(peer);
            }
            // An unanswered WANT moves to another peer next cycle (D-09).
            if let Some(&w) = self.offers.get(&peer).and_then(|o| o.get(&author)) {
                self.refused.insert((peer, author), w);
            }
        }
        if now >= self.node_due && self.db.active() {
            self.announce()
        }
        if now >= self.sum_due {
            self.summaries()
        }
        for a in self.peers.keys().copied().collect::<Vec<_>>() {
            self.flush(a)
        }
    }
}
#[cfg(test)]
#[path = "node_tests.rs"]
mod tests;
