//! Event-driven replication. Every event carries `Now`: protocol timers run
//! on its monotonic milliseconds, record lifetimes on its Unix seconds, so a
//! step of the system clock moves no timer (D-19).
//!
//! This module keeps own writes, received records, the own status and the
//! timers; `transport`, `sync`, `membership`, `subs` and `push` hold the
//! rest, each with its own state.
use crate::{consts::*, db::Db, id::*, manifest::accepts, record::*, wire::*};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};
/// The times of an event, both from the host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Now {
    /// Milliseconds of a monotonic clock that also counts suspend
    /// (CLOCK_BOOTTIME): every protocol timer.
    pub mono: u64,
    /// Unix seconds of the system clock: record lifetimes and the status
    /// `at`, nothing else.
    pub unix: u64,
}
pub struct Config {
    pub key: SigningKey,
    pub roots: Vec<String>,
    /// 32 random bytes the host draws at every start: the nonces of this
    /// run's sessions come from it.
    pub seed: [u8; 32],
    pub addrs: Vec<SocketAddr>,
    pub bootstrap: Vec<SocketAddr>,
    /// Unix seconds the system clock cannot be below: the build time, zero
    /// if unknown. The clock floor is the later of this and the wall time
    /// saved in the snapshot.
    pub floor: u64,
    /// The log level is debug: only then are the per-datagram rows (`send`,
    /// `recv`, `store`) built, the host would drop them otherwise.
    pub debug: bool,
}
#[derive(Debug)]
pub enum Command {
    ReserveSeq(u64),
    SendUdp(SocketAddr, Vec<u8>),
    /// Find the MTU of the route to this address and give it back with
    /// [`Node::route_mtu`].
    Probe(SocketAddr),
    SaveManifest(Arc<[u8]>),
    Deliver(Record),
    Log(Value),
}
#[cfg(feature = "adversary")]
mod adversary;
mod membership;
mod push;
mod subs;
mod sync;
mod transport;
use transport::Transport;
pub struct Node {
    pub input_free: usize,
    pub db: Db,
    pub out: Vec<Command>,
    pub diag: BTreeMap<String, u64>,
    cfg: Config,
    /// Sessions, routes and per-member delivery.
    net: Transport,
    /// Sync in both roles, partner and times, refusal memory.
    sync: sync::Sync,
    /// The own `_sub` and the members' filters.
    subs: subs::Subs,
    /// Down and interest catch-ups.
    push: push::Push,
    /// Tests written for push to every member: each member counts as
    /// subscribed to everything. Push tests turn it off.
    #[cfg(test)]
    everyone: bool,
    /// The simulator's taps on this core's messages.
    #[cfg(feature = "adversary")]
    taps: Option<adversary::Taps>,
    /// Monotonic milliseconds of the start and of the current event.
    start: u64,
    now: u64,
    /// Unix seconds of the current event.
    unix: u64,
    /// The own status waits to be written: at start, and after a write
    /// that failed.
    status_due: bool,
    gc_due: u64,
    /// The choice among failed addresses.
    jitter: u32,
    announced: bool,
    reserving: bool,
    /// Unix seconds of the clock floor: while the system clock is below it
    /// the node signs nothing and runs no GC.
    floor: u64,
    /// Started without a seq file: own writes wait for the first complete
    /// sync and then continue SEQ_GAP above the highest own sequence seen.
    lost: bool,
}
impl Node {
    pub fn start(
        cfg: Config,
        manifest: &[u8],
        snapshot: &[u8],
        bound: u64,
        now: Now,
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
        now: Now,
    ) -> Check<Self> {
        if cfg.addrs.is_empty() {
            return Err(Reason::Config);
        }
        let own = id(cfg.key.verifying_key().as_bytes());
        // The manifest of the trust file, checked against its roots.
        let base = || Db::new(own, manifest, &cfg.roots).map_err(|_| Reason::NoManifest);
        // A running core is always a member.
        if !base()?.members.contains_key(&own) {
            return Err(Reason::Excluded);
        }
        let restored = snapshot.map(|src| base()?.decode_snapshot(src));
        let damaged = matches!(restored, Some(Err(_)));
        let mut db = match restored {
            Some(Ok(d)) => d,
            _ => base()?,
        };
        db.initialize_seq(bound);
        let floor = cfg.floor.max(db.wall);
        db.wall = now.unix.max(floor);
        db.retree(db.wall);
        let mut n = Self {
            input_free: INPUT_QUEUE,
            sync: sync::Sync::new(&cfg.seed, now.mono),
            db,
            jitter: u32::from_be_bytes(cfg.seed[..4].try_into().unwrap()),
            cfg,
            start: now.mono,
            now: now.mono,
            unix: now.unix,
            status_due: true,
            gc_due: now.mono + GC_PERIOD,
            net: Default::default(),
            subs: Default::default(),
            push: Default::default(),
            #[cfg(test)]
            everyone: true,
            #[cfg(feature = "adversary")]
            taps: None,
            out: vec![],
            diag: Default::default(),
            announced: false,
            reserving: false,
            floor,
            lost: bound == 0,
        };
        if damaged {
            n.log("snapshot", json!({"level":"error","reason":"corrupt"}))
        }
        n.push.start = n.own_high();
        n.sub_restored();
        n.rekey();
        n.routes();
        n.reserve()?;
        // The first round: a series with the ring partner, first contact.
        n.sync_tick();
        Ok(n)
    }
    fn reserve(&mut self) -> Check<()> {
        if !self.reserving && !self.lost {
            self.out.push(Command::ReserveSeq(self.db.reserve()?));
            self.reserving = true
        }
        Ok(())
    }
    fn at(&mut self, now: Now) {
        self.now = now.mono;
        self.unix = now.unix;
        // A clock stepped back below the floor does not lower the next one.
        self.db.wall = now.unix.max(self.floor);
    }
    /// The system clock is below the clock floor.
    pub fn clock_behind(&self, now: Now) -> bool {
        now.unix < self.floor
    }
    fn behind(&self) -> bool {
        self.unix < self.floor
    }
    pub fn reserved(&mut self, now: Now, bound: u64) {
        self.at(now);
        if self.reserving && bound > self.db.next {
            self.db.bound = bound;
            self.reserving = false;
            if !self.announced {
                self.announced = true;
                self.announce();
            }
        }
    }
    pub fn snapshot(&self) -> Vec<u8> {
        self.db.snapshot()
    }
    fn log(&mut self, event: &str, mut fields: Value) {
        fields["event"] = event.into();
        fields["t"] = self.now.into();
        self.out.push(Command::Log(fields))
    }
    fn count(&mut self, k: &str) {
        *self.diag.entry(k.to_string()).or_default() += 1
    }
    fn drop_event(&mut self, reason: Reason) {
        self.count(&format!("drop.{reason}"));
        self.log("drop", json!({"reason":reason}))
    }
    /// The local status reply: the published fields with the counters,
    /// down IDs and sizes that stay local.
    pub fn status(&self, now: Now) -> Value {
        let down: Vec<_> = self
            .net
            .peers
            .iter()
            .filter(|(_, p)| p.down)
            .map(|(a, _)| hex(a))
            .take(NODE_DOWN)
            .collect();
        let mut v = self.published();
        v["proto"] = PROTO.into();
        v["at"] = now.unix.into();
        v["uptime"] = (now.mono.saturating_sub(self.start) / 1000).into();
        v["records"] = self.db.records.len().into();
        v["bytes"] = (self.db.records.values())
            .map(|r| r.raw.len())
            .sum::<usize>()
            .into();
        v["members"] = self.db.members.len().into();
        v["down"] = down.into();
        v["diag"] = json!(self.diag);
        v
    }
    /// The published status: the first NODE_ADDRS addresses (D-05), the
    /// version and the manifest serial.
    fn published(&self) -> Value {
        let addr = &self.cfg.addrs[..self.cfg.addrs.len().min(NODE_ADDRS)];
        json!({"addr":addr,"version":env!("CARGO_PKG_VERSION"),"manifest":self.db.manifest.serial})
    }
    /// The own status value; addresses past NODE_ADDRS are named in a
    /// warning.
    fn status_value(&mut self) -> String {
        if let Some(left) = self.cfg.addrs.get(NODE_ADDRS..).filter(|l| !l.is_empty()) {
            let left = left.to_vec();
            self.log(
                "addr",
                json!({"level":"warn","reason":"more than 8 addresses, set advertise","dropped":left}),
            );
        }
        self.published().to_string()
    }
    /// The own status is missing or has lived half of its lifetime on the
    /// wall clock, which a clock step may move either way.
    fn status_aging(&self) -> bool {
        (self.db.get(self.db.own, "_node")).is_none_or(|r| r.expires <= self.unix + APP_TTL / 2)
    }
    fn announce(&mut self) {
        // Below the clock floor the periodic error log stands for it.
        if self.behind() {
            self.status_due = true;
            return;
        }
        let data = self.status_value();
        let result = self.write(Write {
            path: "_node",
            value: data.as_bytes(),
            expires: self.unix + APP_TTL,
            props: &[],
            flags: 2,
        });
        if let Err(e) = &result {
            self.log("status", json!({"level":"error","reason":e}));
        }
        self.status_due = result.is_err();
    }
    pub fn addrs(&mut self, now: Now, addrs: Vec<SocketAddr>) {
        self.at(now);
        if !addrs.is_empty() && self.cfg.addrs != addrs {
            self.cfg.addrs = addrs;
            self.announce()
        }
    }
    fn write(&mut self, w: Write<'_>) -> Check<Record> {
        if self.behind() {
            return Err(Reason::Clock);
        }
        if self.db.next >= self.db.bound {
            self.reserve()?;
            return Err(Reason::Quota);
        }
        let r = Record::sign(&self.cfg.key, self.db.next, w)?;
        self.db.accept(r.clone(), self.unix)?;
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
        now: Now,
        target: Id,
        path: &str,
        value: &[u8],
        props: &[u8],
        retain: bool,
        ttl: Option<u32>,
    ) -> Check<()> {
        self.at(now);
        if !self.db.members.contains_key(&target) {
            return Err(Reason::Member);
        }
        if !valid_path(path, false) {
            return Err(Reason::Format);
        }
        check_props(props)?;
        let path = if target == self.db.own {
            path.into()
        } else {
            format!("_to/{}/{path}", hex(&target))
        };
        // A remote write the target does not accept would never reach its
        // applications: refuse it here (P4).
        if !accepts(&self.db.members, self.db.own, &path) {
            return Err(Reason::Acl);
        }
        let delete = retain && value.is_empty();
        let ttl = if delete {
            APP_TTL
        } else {
            ttl.map_or(APP_TTL, u64::from).min(TTL_MAX)
        };
        if ttl == 0 {
            return Err(Reason::Expired);
        }
        // A deletion outlives every version it supersedes (D-20).
        let expires = if delete {
            self.db.tombstone_expiry(&path, now.unix)
        } else {
            now.unix + ttl
        };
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
            expires,
        });
        if let Err(e) = result {
            self.drop_event(e)
        }
        result.map(|_| ())
    }
    fn stored(&mut self, r: &Record) {
        if self.cfg.debug {
            self.log(
                "store",
                json!({"author":hex(&r.author),"seq":r.seq,"path":r.path}),
            );
        }
        if r.path == "_node" {
            self.routes();
            if let Some(list) = self.net.routes.get(&r.author) {
                for x in list {
                    self.net.bad.remove(&(r.author, *x));
                }
            }
        }
        if r.path == "_sub" {
            self.sub_stored(r)
        }
        self.out.push(Command::Deliver(r.clone()));
    }
    fn ingest(&mut self, bytes: &[u8]) -> Check<()> {
        let r = Record::parse(bytes)?;
        if r.path == "_manifest" {
            return self.install(r, false);
        }
        let a = r.author;
        let clones = self.db.clones;
        let result = self.db.accept(r.clone(), self.unix);
        if let Err(e) = result {
            self.refuse(&r, e)
        }
        let signed = matches!(
            result,
            Ok(()) | Err(Reason::Expired | Reason::Stale | Reason::Dup)
        );
        let ahead = a == self.db.own && r.seq >= self.db.next && signed;
        // Without a seq file the own records peers return are the way to
        // the next sequence, not clones.
        if self.db.clones > clones || ahead && !self.lost {
            self.count("clone");
            self.log(
                "clone",
                json!({"author":hex(&a),"seq":r.seq,"level":"error"}),
            );
        }
        if ahead {
            self.db.next = r.seq.saturating_add(1);
            if self.db.next >= self.db.bound {
                self.reserve()?
            }
        }
        if result.is_ok() {
            self.stored(&r)
        }
        result
    }
    fn data(&mut self, a: Id, m: &Msg) -> Check<()> {
        let list = match m {
            Msg::Rec(_, l) => l.clone(),
            // The original may have arrived before the MTU drop.
            // Its re-cut tails must not occupy an assembly slot.
            Msg::Frag(_, h, ..)
                if self.db.holds(h) || self.net.assemblies.seen(a, *h, self.now) =>
            {
                self.net.assemblies.discard(a, *h);
                return Ok(());
            }
            Msg::Frag(..) => match self.net.assemblies.push(a, self.now, m)? {
                Some(b) => vec![b],
                None => return Ok(()),
            },
            _ => return Err(Reason::Format),
        };
        for b in list {
            // A manifest in this list removed the node: it stops now.
            if self.excluded() {
                break;
            }
            self.net.assemblies.delivered(a, hash(&b), self.now);
            if let Err(e) = self.ingest(&b) {
                self.drop_event(e);
            }
        }
        Ok(())
    }
    pub fn udp(&mut self, now: Now, from: SocketAddr, b: &[u8]) {
        self.at(now);
        if let Err(reason) = self.handle(from, b) {
            self.drop_event(reason)
        }
    }
    /// An authenticated message of `a` in the current session.
    fn message(&mut self, a: Id, m: Msg) -> Check<()> {
        if self.cfg.debug {
            self.log("recv", json!({"peer":hex(&a),"msg_id":m.number()}));
        }
        #[cfg(feature = "adversary")]
        if let (Some(t), Msg::Sync(..)) = (self.taps.as_mut(), &m) {
            t.heard.push((a, m.clone()))
        }
        let p = self.net.peers.entry(a).or_default();
        // Leave the ID open for a retry only when this sender can free
        // a slot. Duplicates still need an ACK, even with all slots full.
        if let Msg::Frag(n, h, ..) = &m
            && p.fresh(*n)
            && self.net.assemblies.blocked(a, *h)
            && !self.db.holds(h)
            && !self.net.assemblies.seen(a, *h, self.now)
        {
            return Err(Reason::Reassembly);
        }
        // The same for a query of a member that leaves too many SYNC
        // frames unacknowledged: its ACKs make room (D-28).
        if let Msg::Sync(n, _, op) = &m
            && op.query()
            && p.fresh(*n)
            && p.syncing() + self.sync.wanted(a) >= SYNC_UNACKED
        {
            return Err(Reason::Sync);
        }
        let fresh = match m.number() {
            Some(n) => p.receive(n, self.now)?,
            None => true,
        };
        // A fresh numbered datagram shows the partner at work: a WANT
        // answered by a long stream of records restarts its wait.
        // Contact is restored by a packet the window takes. The down
        // catch-up is queued before the packet is handled: the pushes
        // still in flight as whole records are not queued again, also if
        // the packet acknowledges them. Those in fragments are (D-29).
        let up = std::mem::replace(&mut p.down, false);
        if up {
            self.log("up", json!({"peer":hex(&a)}));
            self.push_up(a);
        }
        let mut result = Ok(());
        // A fresh numbered datagram shows the partner at work: a WANT
        // answered by a long stream of records restarts its wait.
        if fresh && m.number().is_some() {
            self.sync_heard(a);
        }
        if fresh {
            result = match m {
                Msg::Rec(..) | Msg::Frag(..) => self.data(a, &m),
                Msg::Ack(ids, c) => {
                    (self.net.peers.get_mut(&a).unwrap()).acknowledged(self.now, &ids, c);
                    self.sync_acked(a);
                    Ok(())
                }
                // Every copy of CONF the window takes gets an ACK, so a
                // lost ACK costs the initiator one retry.
                Msg::Conf(..) => {
                    self.ack_now(a);
                    Ok(())
                }
                Msg::Sync(n, q, op) => self.sync_msg(a, n, q, op),
                Msg::Init(_) | Msg::Resp(..) => Ok(()),
            }
        }
        self.flush(a);
        result
    }
    pub fn tick(&mut self, t: Now) {
        self.at(t);
        let now = t.mono;
        if now >= self.gc_due {
            self.gc_due = now + GC_PERIOD;
            self.net.bad.retain(|_, t| *t > now);
            // A clock below the floor is known wrong: GC would keep what
            // has expired and sign tombstones with lifetimes cut short.
            let due = if self.behind() {
                self.log(
                    "clock",
                    json!({"level":"error","reason":Reason::Clock,"floor":self.floor,"unix":t.unix}),
                );
                vec![]
            } else {
                self.db.gc(t.unix)
            };
            // A tombstone refused locally is tried again at the next GC,
            // its shadow_until kept (D-22).
            for (path, expires) in due {
                let w = Write {
                    path: &path,
                    value: &[],
                    props: &[],
                    flags: 3,
                    expires,
                };
                if let Err(e) = self.write(w) {
                    self.log("tombstone", json!({"level":"warn","path":path,"reason":e}));
                }
            }
            self.routes();
        }
        self.net.assemblies.expire(now);
        self.sync_tick();
        // Republished at half its lifetime; a failed one is retried.
        if self.announced && (self.status_due || self.status_aging()) {
            self.announce()
        }
        self.sub_tick();
        self.push_tick();
        for a in self.net.links.keys().copied().collect::<Vec<_>>() {
            self.retry(a)
        }
        for a in self.net.peers.keys().copied().collect::<Vec<_>>() {
            self.flush(a)
        }
    }
}
#[cfg(test)]
#[path = "node_tests.rs"]
mod tests;
