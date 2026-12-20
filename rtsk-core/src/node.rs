//! Event-driven replication. All time arguments are Unix milliseconds.
use crate::{
    consts::*,
    db::{Db, Status},
    frag::Assemblies,
    id::*,
    pair::Keys,
    peer::{Peer, Window},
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
    /// Pair keys with the members of the installed manifest.
    keys: Keys,
    /// Own datagram counter per peer within the own epoch, never reset.
    counters: BTreeMap<Id, u64>,
    /// Replay protection per peer; kept when the peer state is reset. The
    /// highest epochs and counters also live in `db.epochs` for the
    /// snapshot.
    windows: BTreeMap<Id, Window>,
    /// The source of each member's last datagram that raised its counter.
    learned: BTreeMap<Id, SocketAddr>,
    /// A configured bootstrap address that answered as a member with no
    /// route, until the time given or until the member is routed: it is
    /// only ever probed. A spoofed HELLO can name the wrong member, so an
    /// unanswered hint expires and never stops greeting the address.
    hints: BTreeMap<Id, (SocketAddr, u64)>,
    /// Members removed by the installed manifest that still get it under
    /// the old pair key, at their last route, until it is acknowledged or
    /// RETRIES run out; then their key and peer state go.
    leaving: BTreeMap<Id, SocketAddr>,
    /// Leaving members whose removal went again after a restart: once
    /// only, so that a removed member cannot keep its leaving state open.
    renewed: BTreeSet<Id>,
    /// Where the own datagram IDs continue, with the peer's epoch then, for
    /// each removed member (or each member while this node is excluded): the
    /// own IDs to a peer never restart within the own epoch. One small
    /// entry per member ever removed.
    next_ids: BTreeMap<Id, (u32, Option<u32>)>,
    /// Peers whose next new numbered datagram restarts the receive state:
    /// this node started, returned or got the member back, and the peer's
    /// IDs continue where they were.
    resync: BTreeSet<Id>,
    routes: BTreeMap<Id, Vec<SocketAddr>>,
    /// Addresses that failed for one member, until the time given.
    bad: BTreeMap<(Id, SocketAddr), u64>,
    /// Addresses answered with an empty HELLO, until the time given.
    replies: BTreeMap<SocketAddr, u64>,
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
            // Nodes started in the same second must not share the jitter.
            seed: cfg.epoch ^ u32::from_be_bytes(own[..4].try_into().unwrap()),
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
            keys: Default::default(),
            counters: Default::default(),
            windows: Default::default(),
            learned: Default::default(),
            hints: Default::default(),
            leaving: Default::default(),
            renewed: Default::default(),
            next_ids: Default::default(),
            resync: Default::default(),
            bad: Default::default(),
            routes: Default::default(),
            replies: Default::default(),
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
        // Peers continue their IDs across this start: each one's first new
        // numbered datagram sets the receive state (D-18).
        if n.db.active() {
            n.resync = n.peers().into_iter().collect();
        }
        // Want IDs do not repeat across own starts: stream datagrams a peer
        // still has in flight from an earlier run match no new stream.
        n.serial = n.cfg.epoch << 16;
        n.rekey();
        n.routes();
        n.reserve()?;
        Ok(n)
    }
    fn rekey(&mut self) {
        let members = self.db.members.iter().map(|(a, m)| (*a, m.key.as_str()));
        let leaving = &self.leaving;
        self.keys
            .rebuild(&self.cfg.key, members, |a| leaving.contains_key(a))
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
        // Counters and down IDs are best effort: drop them one at a time.
        let mut data = v.to_string();
        while data.len() > NODE_MAX && v["diag"].as_object().is_some_and(|d| !d.is_empty()) {
            let d = v["diag"].as_object_mut().unwrap();
            let last = d.keys().next_back().unwrap().clone();
            d.remove(&last);
            data = v.to_string();
        }
        while data.len() > NODE_MAX && v["down"].as_array().is_some_and(|d| !d.is_empty()) {
            v["down"].as_array_mut().unwrap().pop();
            data = v.to_string();
        }
        data
    }
    /// Manifest entries and own endpoints with the members they belong to.
    fn fixed(&self) -> BTreeMap<SocketAddr, Vec<Id>> {
        let mut fixed: BTreeMap<SocketAddr, Vec<Id>> = BTreeMap::new();
        for (&a, m) in &self.db.members {
            for x in &m.addr {
                fixed.entry(*x).or_default().push(a);
            }
        }
        for x in &self.cfg.addrs {
            fixed.entry(*x).or_default().push(self.db.own);
        }
        fixed
    }
    /// Candidate addresses of member `a`: the source of its last datagram
    /// that raised its counter, then its status addresses and its manifest
    /// entries stably ranked by `prefer`. The learned address stays first:
    /// it is where the member was last heard, and a preferred CIDR does not
    /// make an old address current. A status cannot name another member's
    /// manifest entry or an own endpoint.
    fn route(
        &self,
        a: Id,
        status: Option<Status>,
        fixed: &BTreeMap<SocketAddr, Vec<Id>>,
    ) -> Vec<SocketAddr> {
        let mine = |x: &SocketAddr| fixed.get(x).is_none_or(|o| o.iter().all(|b| *b == a));
        let mut list: Vec<SocketAddr> = status
            .into_iter()
            .flat_map(|s| s.addr)
            .filter(mine)
            .collect();
        list.extend(self.db.members.get(&a).into_iter().flat_map(|m| &m.addr));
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
        list.splice(0..0, self.learned.get(&a).copied());
        let mut unique = BTreeSet::new();
        list.retain(|x| unique.insert(*x));
        list
    }
    /// Rebuild candidate addresses and the MTUs of members' statuses.
    fn routes(&mut self) {
        let fixed = self.fixed();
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
        self.routes = statuses
            .into_iter()
            .map(|(a, s)| (a, self.route(a, s, &fixed)))
            .collect();
    }
    /// An authenticated datagram of `a` that raised its counter came from
    /// `from`: the peer is there now.
    fn learn(&mut self, a: Id, from: SocketAddr) {
        self.bad.remove(&(a, from));
        self.hints.remove(&a);
        if self.learned.insert(a, from) != Some(from) {
            let list = self.route(a, self.status_of(a), &self.fixed());
            self.routes.insert(a, list);
        }
    }
    fn addr(&self, a: Id) -> Option<SocketAddr> {
        if let Some(x) = self.leaving.get(&a) {
            return Some(*x);
        }
        let Some(list) = self.routes.get(&a).filter(|l| !l.is_empty()) else {
            return (self.hints.get(&a))
                .filter(|(_, t)| *t > self.now)
                .map(|(x, _)| *x);
        };
        list.iter()
            .find(|x| self.bad.get(&(a, **x)).is_none_or(|t| *t <= self.now))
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
    /// The datagram `m` to `peer` with the next own counter and its MAC.
    fn seal(&mut self, peer: Id, m: &Msg) -> Option<Vec<u8>> {
        let key = self.keys.send(&peer)?;
        let c = self.counters.entry(peer).or_default();
        *c += 1;
        Some(m.encode(self.db.own, self.cfg.epoch, *c, key))
    }
    fn send(&mut self, to: SocketAddr, peer: Id, m: Msg) {
        let Some(b) = self.seal(peer, &m) else { return };
        self.log("send", json!({"peer":to,"msg_id":m.number(),"type":b[1]}));
        self.out.push(Command::SendUdp(to, b))
    }
    fn send_hello(&mut self, to: SocketAddr) {
        let b = Msg::Hello.encode(self.db.own, self.cfg.epoch, 0, &[0; 32]);
        self.log("send", json!({"peer":to,"type":b[1]}));
        self.out.push(Command::SendUdp(to, b))
    }
    /// Answer a member's empty HELLO with an empty HELLO, at most once per
    /// address per HELLO_REPLY: no larger than the request. Never an
    /// authenticated datagram: an attacker could relay a fresh one from its
    /// own address and move a route there. A full map evicts its oldest
    /// entry, so spoofed sources cannot block the replies to others.
    fn reply(&mut self, to: SocketAddr) {
        if !self.db.active() || self.replies.get(&to).is_some_and(|&t| t > self.now) {
            return;
        }
        if self.replies.len() >= INPUT_QUEUE {
            let now = self.now;
            self.replies.retain(|_, t| *t > now);
        }
        if self.replies.len() >= INPUT_QUEUE
            && let Some(old) = (self.replies.iter())
                .min_by_key(|(x, t)| (**t, **x))
                .map(|(x, _)| *x)
        {
            self.replies.remove(&old);
        }
        self.replies.insert(to, self.now + HELLO_REPLY);
        self.send_hello(to)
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
        self.send_queue(a);
        if self.leaving.contains_key(&a) {
            let p = self.peers.get(&a);
            if p.is_none_or(|p| p.down || p.pending() == 0) {
                self.forget(a, p.is_some_and(|p| !p.down))
            }
        }
    }
    /// The removal of `a` is delivered or RETRIES ran out: drop its key,
    /// route and peer state.
    fn forget(&mut self, a: Id, delivered: bool) {
        self.leaving.remove(&a);
        self.renewed.remove(&a);
        self.restarted.remove(&a);
        self.windows.remove(&a);
        self.drop_peer(a);
        self.assemblies.clear(a);
        self.bad.retain(|(b, _), _| *b != a);
        self.rekey();
        self.log("removed", json!({"peer":hex(&a),"delivered":delivered}))
    }
    fn drop_peer(&mut self, a: Id) {
        if let Some(p) = self.peers.remove(&a) {
            self.next_ids.insert(a, (p.continue_at(), p.epoch));
        }
    }
    fn send_queue(&mut self, a: Id) {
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
            self.bad.insert((a, to), self.now + ADDR_RETRY);
            self.wants.retain(|_, v| v.peer != a);
            self.pages.remove(&a);
            self.offers.remove(&a);
            self.refused.retain(|(p, _), _| *p != a);
            self.log("down", json!({"peer":hex(&a)}))
        }
        if let Some(m) = ack {
            self.send(to, a, m)
        }
        for (m, retry) in list {
            if retry {
                self.count("retx");
                self.log("retx", json!({"peer":hex(&a),"msg_id":m.number()}))
            }
            self.send(to, a, m)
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
        if result.is_ok() {
            self.node_due = self.now + NODE_PERIOD;
            self.greet()
        }
    }
    /// First contact with bootstrap endpoints whose member is not known:
    /// an empty HELLO, which a member answers with SUM. Only a route, which
    /// authenticated data set, makes an address known: a hint, which an
    /// unauthenticated HELLO set, does not.
    fn greet(&mut self) {
        for addr in self.cfg.bootstrap.clone() {
            if !self.routes.values().any(|v| v.contains(&addr)) {
                self.send_hello(addr)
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
                    self.bad.remove(&(r.author, *x));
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
        let was_active = self.db.active();
        let last: BTreeMap<Id, SocketAddr> = self
            .peers()
            .into_iter()
            .filter_map(|a| Some((a, self.addr(a)?)))
            .collect();
        let before: BTreeSet<Id> = self.db.members.keys().copied().collect();
        self.db.install(r.clone())?;
        // A member removed now gets the manifest under the old pair key,
        // the only one it can verify, through the reliable queue (D-15).
        let members = &self.db.members;
        self.leaving.retain(|a, _| !members.contains_key(a));
        self.resync.retain(|a| members.contains_key(a));
        if self.db.active() {
            for (a, x) in last {
                if !self.db.members.contains_key(&a) {
                    self.leaving.insert(a, x);
                }
            }
        } else {
            self.leaving.clear()
        }
        // A readmitted member starts with no replay state: its epoch may
        // have run ahead of the clock it has now (a lost data directory),
        // and readmission is how the operator lets it in again.
        for a in self.db.members.keys() {
            if !before.contains(a) {
                self.windows.remove(a);
                self.db.epochs.remove(a);
            }
        }
        let (members, leaving) = (&self.db.members, &self.leaving);
        let kept = |a: &Id| members.contains_key(a) || leaving.contains_key(a);
        self.windows.retain(|a, _| kept(a));
        self.restarted.retain(kept);
        self.renewed.retain(|a| leaving.contains_key(a));
        // A member added now (every member, when this node returns) gets
        // the own IDs where they stopped, and may have dropped its state:
        // its next numbered datagram sets the receive state.
        if self.db.active() && !was_active {
            self.peers.clear();
        }
        for a in self.peers() {
            if self.db.active() && (!was_active || !before.contains(&a)) {
                self.resync.insert(a);
                if let Some((next, epoch)) = self.next_ids.remove(&a) {
                    self.peers.insert(a, Peer::continuing(next, epoch));
                }
            }
        }
        self.rekey();
        // Without statuses an excluded node probes members where they were.
        if !self.db.active() {
            for (id, list) in &old {
                if let Some(x) = list.first() {
                    self.learned.entry(*id).or_insert(*x);
                }
            }
        }
        self.out.push(Command::SaveManifest(r.raw.clone()));
        self.log(
            "manifest",
            json!({"level":"info","network":self.db.manifest.network,"serial":r.seq}),
        );
        for a in old.into_keys() {
            if !self.db.members.contains_key(&a) {
                if !self.leaving.contains_key(&a) {
                    self.drop_peer(a);
                }
                self.assemblies.clear(a);
                self.pages.remove(&a);
                self.offers.remove(&a);
                self.refused.retain(|(p, _), _| *p != a);
            }
        }
        self.learned
            .retain(|id, _| self.db.members.contains_key(id));
        self.hints.retain(|id, _| self.db.members.contains_key(id));
        self.wants.clear();
        self.pages.clear();
        self.offers.clear();
        self.refused.clear();
        self.routes();
        if self.db.active() {
            for a in self.leaving.keys().copied().collect::<Vec<_>>() {
                let p = self.peers.entry(a).or_default();
                // Only the manifest goes; a peer marked down gets one more
                // round of RETRIES for it.
                p.clear_queue();
                p.down = false;
                p.enqueue(r.clone(), 0);
                self.flush(a)
            }
            self.broadcast(&r);
            self.announce();
            self.summaries()
        } else {
            self.log("member", json!({"level":"error","reason":"not a member"}));
            for a in self.peers.keys().copied().collect::<Vec<_>>() {
                self.drop_peer(a)
            }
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
        self.log("sum", json!({}));
        for a in self.peers() {
            if let Some(x) = self.addr(a) {
                self.send(x, a, Msg::Sum(digest))
            }
        }
        self.greet()
    }
    /// SUMFULL pages to `a` at its route: a late or replayed datagram,
    /// which does not route, never directs the answer.
    fn full(&mut self, a: Id) {
        let Some(to) = self.addr(a) else { return };
        let mtu = self.mtu(a);
        let marks: Vec<_> = self.db.marks.iter().map(|(a, w)| (*a, *w)).collect();
        let cap = (mtu - HEADER - 2) / 24;
        for (i, b) in marks.chunks(cap).enumerate() {
            self.send(
                to,
                a,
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
        self.send(to, peer, Msg::Want(w, a, from))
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
    fn ingest(&mut self, peer: Id, w: u32, bytes: &[u8]) -> Check<()> {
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
        let (w, list) = match m {
            Msg::Rec(_, w, l) => (*w, l.clone()),
            Msg::Frag(_, w, h, ..) => {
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
                (*w, vec![b])
            }
            _ => return Err("format"),
        };
        for b in list {
            if let Err(e) = self.ingest(a, w, &b) {
                self.drop_event(e);
                // Only the stream's own peer can end it with a bad record.
                if !matches!(e, "expired" | "stale" | "dup")
                    && self.wants.get(&w).is_some_and(|s| s.peer == a)
                {
                    self.wants.remove(&w);
                }
            }
        }
        Ok(())
    }
    pub fn udp(&mut self, now: u64, from: SocketAddr, b: &[u8]) {
        self.now = now;
        if let Err(reason) = self.handle(from, b) {
            self.drop_event(reason)
        }
    }
    fn handle(&mut self, from: SocketAddr, b: &[u8]) -> Check<()> {
        let keys = &self.keys;
        // An unknown sender gets no reply at all (D-15).
        let ((a, epoch, counter), m) = Msg::parse(b, MTU_MAX, |s| keys.recv(s).copied())?;
        if let Msg::Hello = m {
            return self.hello(from, a);
        }
        // The MAC holds: only a replay remains to refuse. Any other source
        // address is the peer roaming.
        // A window restored from the snapshot refuses every counter it
        // covers; the first datagram above them may predate the last
        // snapshot of a crash, so only a newer epoch or a counter above one
        // seen in this run routes.
        let restored = self.db.epochs.get(&a).copied();
        let w = (self.windows.entry(a)).or_insert_with(|| Window::restored(restored));
        let raised = w.accept(epoch, counter)?;
        if let Some(s) = w.saved().filter(|_| self.db.members.contains_key(&a)) {
            self.db.epochs.insert(a, s);
        }
        if let Some(x) = self.leaving.get_mut(&a) {
            // A removed member: only the ACK of its removal counts.
            if raised {
                *x = from
            }
            // It restarted: the removal goes again with fresh retries, once.
            let p = self.peers.entry(a).or_default();
            if p.epoch.is_some_and(|e| e != epoch) && self.renewed.insert(a) {
                p.restart(epoch);
                p.clear_queue();
                p.enqueue(self.db.signed.clone(), 0);
                self.restarted.insert(a);
                self.assemblies.clear(a);
            }
            p.epoch = Some(epoch);
            let Msg::Ack(ids, c) = m else {
                self.flush(a);
                return Err("member");
            };
            if let Some(p) = self.peers.get_mut(&a) {
                p.acknowledged(self.now, &ids, c)
            }
            self.flush(a);
            return Ok(());
        }
        if raised {
            self.learn(a, from)
        }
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
            // A restarted peer numbers from one again; the own IDs continue
            // and it takes them from its first new one (D-18).
            self.resync.remove(&a);
            p.restart(epoch);
            self.assemblies.clear(a);
            self.wants.retain(|_, s| s.peer != a);
            self.pages.remove(&a);
            self.offers.remove(&a);
            self.refused.retain(|(p, _), _| *p != a);
        }
        p.epoch = Some(epoch);
        p.down = false;
        let active = self.db.active();
        // Only a new datagram sets the receive state of a resync: a replayed
        // old one, or the first after a restore, is processed and
        // acknowledged without it.
        let fresh = match m.number() {
            Some(n) if active && raised && self.resync.remove(&a) => p.resume(n, self.now)?,
            Some(n) if active && self.resync.contains(&a) => {
                p.ack_only(n, self.now);
                true
            }
            Some(n) if active => p.receive(n, self.now)?,
            Some(n) => {
                p.ack_only(n, self.now);
                true
            }
            None => true,
        };
        if up {
            self.refused.retain(|(p, _), _| *p != a);
            self.log("up", json!({"peer":hex(&a)}));
            if let Some(to) = self.addr(a) {
                self.send(to, a, Msg::Sum(self.digest()))
            }
        }
        let number = m.number();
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
                        self.full(a)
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
                Msg::Hello => {}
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
        // A manifest that changed the own membership dropped the peer
        // state; the datagram that carried it is still acknowledged, and
        // an active node continues at the sender's ID.
        if let Some(n) = number
            && (self.resync.contains(&a) || !self.peers.contains_key(&a))
        {
            let p = self.peers.entry(a).or_default();
            if p.epoch.is_some_and(|e| e != epoch) {
                p.restart(epoch)
            }
            p.epoch = Some(epoch);
            if self.db.active() && raised {
                self.resync.remove(&a);
                p.resume(n, self.now)?;
            } else {
                p.ack_only(n, self.now)
            }
        }
        self.flush(a);
        Ok(())
    }
    /// An empty HELLO from `a`, unauthenticated: a request for contact.
    /// It never moves a route and never gets an authenticated answer,
    /// except a probe of a configured bootstrap address.
    fn hello(&mut self, from: SocketAddr, a: Id) -> Check<()> {
        if a == self.db.own {
            return Ok(());
        }
        if !self.db.members.contains_key(&a) {
            return Err("member");
        }
        // A bootstrap address answered as a member without a route:
        // probe it with authenticated SUMs, whose answers route. Two, since
        // a member with no saved state of this node routes only from its
        // second datagram.
        if self.cfg.bootstrap.contains(&from) {
            if self.addr(a).is_none() {
                self.hints.insert(a, (from, self.now + ADDR_RETRY));
                for _ in 0..2 {
                    self.send(from, a, Msg::Sum(self.digest()))
                }
            }
        } else {
            self.reply(from)
        }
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
            self.hints.retain(|_, (_, t)| *t > now);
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
