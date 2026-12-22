//! Virtual time and a directed packet network around unmodified node cores.
//! Events have deterministic insertion order. Bandwidth is shared across incoming links.
//! A node can be made a malicious member (`adversary`): its own core with
//! its messages tapped, rewritten and supplemented from a seed.
mod adversary;
mod queue;
mod rng;
pub use adversary::{ALL, Adversary, Behavior};

use ed25519_dalek::SigningKey;
use rng::SimRng;
use rtsk_core::{
    consts::{ACK_DELAY, INPUT_QUEUE, MTU_MAX, MTU_MIN},
    id::{Id, hex},
    manifest::{Manifest, Member},
    node::{Command, Config, Node, Now},
    record::Check,
};
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
};
pub type Time = u64;
const ORIGIN: Time = 1_800_000_000_000;

#[derive(Clone, Copy, Debug)]
pub struct Link {
    pub up: bool,
    pub loss: f64,
    /// Mean burst length in packets. One means independent loss.
    pub burst: f64,
    /// Uniform delay bounds in milliseconds. Jitter can reorder packets.
    pub latency: (Time, Time),
    pub duplicate: f64,
    pub mtu: usize,
}
impl Default for Link {
    fn default() -> Self {
        Self {
            up: true,
            loss: 0.,
            burst: 1.,
            latency: (1, 20),
            duplicate: 0.,
            mtu: 1500,
        }
    }
}
impl Link {
    fn lost(self, bad: &mut bool, rng: &mut SimRng) -> bool {
        if self.burst <= 1. {
            return rng.chance(self.loss);
        }
        let r = 1. / self.burst;
        let p = if self.loss >= 1. {
            1.
        } else {
            self.loss * r / (1. - self.loss)
        };
        *bad = if *bad { !rng.chance(r) } else { rng.chance(p) };
        *bad
    }
}

#[derive(Default)]
pub struct Observations {
    /// First delivery to the local subscriber interface per record hash.
    pub deliveries: BTreeMap<(usize, Id), Time>,
    pub manifests: BTreeMap<(usize, u64), Time>,
    /// Bytes sent per node, indexed by datagram type.
    pub bytes: Vec<[u64; 11]>,
    pub max_queue: Vec<usize>,
    pub input_drops: Vec<u64>,
    pub logs: Vec<serde_json::Value>,
}
impl Observations {
    pub fn json_lines(&self) -> String {
        let mut out = String::new();
        for log in &self.logs {
            out.push_str(&log.to_string());
            out.push('\n')
        }
        out
    }
}
#[derive(Default)]
struct Cpu {
    rate: Option<f64>,
    busy_until: f64,
    queue: VecDeque<(SocketAddr, Vec<u8>)>,
}
struct Slot {
    node: Option<Node>,
    addr: SocketAddr,
    clock: i64,
    bound: u64,
    /// The accepted manifest of the trust file; its roots are the trusted
    /// ones.
    disk: Vec<u8>,
    cpu: Cpu,
    bps: u64,
    wire_us: u64,
    /// The union of the filters of the node's MQTT sessions, reported at
    /// each start as clients reconnect: `#` unless a test sets it.
    subs: Vec<String>,
    /// A malicious member: its core's messages are tapped.
    adversary: Option<Adversary>,
}
pub enum Action {
    Load(usize, Vec<u8>),
    Partition(usize, bool),
    Address(usize, SocketAddr),
    Stop(usize),
    Restart(usize, Vec<u8>, bool),
    Cpu(usize, Option<f64>),
}
enum Event {
    Admin(Action),
    Udp(SocketAddr, usize, SocketAddr, Vec<u8>),
    Cpu(usize),
}
pub struct Sim {
    pub obs: Observations,
    pub links: Vec<Vec<Link>>,
    pub logging: bool,
    pub now: Time,
    slots: Vec<Slot>,
    bad: Vec<Vec<bool>>,
    rng: SimRng,
    sequence: u64,
    /// The simulation seed and the starts so far: the host seed of every
    /// start derives from both.
    seed: u64,
    starts: u64,
    events: queue::Queue<Event>,
    tick: Time,
}
/// Synthetic deterministic simulator keys. Never use outside simulations.
pub fn key(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[u8::try_from(i + 1).unwrap(); 32])
}
pub fn root() -> SigningKey {
    key(251)
}
fn addr(i: usize) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, (i + 1) as u8], 7400))
}
/// The root keys of a signed manifest, as the trust file keeps them.
fn roots(signed: &[u8]) -> Vec<String> {
    let r = rtsk_core::record::Record::parse(signed).unwrap();
    serde_json::from_slice::<Manifest>(r.value())
        .unwrap()
        .root_keys
}
pub fn manifest(n: usize) -> Manifest {
    Manifest {
        v: 1,
        network: "simulation".into(),
        root_keys: vec![hex(root().verifying_key().as_bytes())],
        serial: 1,
        sync: None,
        nodes: (0..n)
            .map(|i| Member {
                key: hex(key(i).verifying_key().as_bytes()),
                name: format!("node-{i}"),
                tags: vec![],
                addr: vec![addr(i)],
                accept_to: vec![],
            })
            .collect(),
    }
}
impl Sim {
    pub fn node_mut(&mut self, i: usize) -> &mut Node {
        self.slots[i].node.as_mut().unwrap()
    }
    /// Unix milliseconds of node i's wall clock.
    pub fn unix_ms(&self, i: usize) -> Time {
        (ORIGIN + self.now).saturating_add_signed(self.slots[i].clock)
    }
    pub fn new(n: usize, seed: u64, link: Link) -> Self {
        let signed = manifest(n).sign(&root()).unwrap();
        let mut sim = Self {
            obs: Observations {
                bytes: vec![[0; 11]; n],
                max_queue: vec![0; n],
                input_drops: vec![0; n],
                ..Default::default()
            },
            links: vec![vec![link; n]; n],
            logging: true,
            now: 0,
            slots: (0..n)
                .map(|i| Slot {
                    node: None,
                    addr: addr(i),
                    clock: 0,
                    bound: 0,
                    disk: signed.clone(),
                    cpu: Cpu::default(),
                    bps: 0,
                    wire_us: 0,
                    subs: vec!["#".into()],
                    adversary: None,
                })
                .collect(),
            bad: vec![vec![false; n]; n],
            rng: SimRng::derive(seed, 0),
            sequence: 0,
            seed,
            starts: 0,
            events: queue::Queue::new(),
            tick: ACK_DELAY,
        };
        for i in 0..n {
            sim.restart(i, &[], true)
        }
        sim
    }
    pub fn node(&self, i: usize) -> &Node {
        self.slots[i].node.as_ref().unwrap()
    }
    pub fn id(&self, i: usize) -> Id {
        self.node(i).db.own
    }
    pub fn addr(&self, i: usize) -> SocketAddr {
        self.slots[i].addr
    }
    /// The times of an event at node i: the simulated time on the
    /// monotonic clock, its own wall clock in seconds.
    fn time(&self, i: usize) -> Now {
        Now {
            mono: self.now,
            unix: self.unix_ms(i) / 1000,
        }
    }
    /// Step node i's wall clock to `offset` ms from the simulated time; its
    /// monotonic clock does not move.
    pub fn set_clock(&mut self, i: usize, offset: i64) {
        self.slots[i].clock = offset
    }
    /// Limit every path to and from node i to `mtu` bytes of UDP payload.
    /// Nodes learn it as from the host: by probe, and after a datagram
    /// above it (EMSGSIZE).
    pub fn set_mtu(&mut self, i: usize, mtu: usize) {
        for j in 0..self.slots.len() {
            self.links[i][j].mtu = mtu;
            self.links[j][i].mtu = mtu;
        }
    }
    pub fn set_bandwidth(&mut self, i: usize, bps: u64) {
        self.slots[i].bps = bps
    }
    pub fn stop(&mut self, i: usize) {
        let s = &mut self.slots[i];
        s.node = None;
        s.cpu.queue.clear();
        s.cpu.busy_until = 0.;
    }
    /// `rtsk join` with a new invite: the trust file gets `manifest`; the
    /// node starts again with the given snapshot.
    pub fn join(&mut self, i: usize, manifest: Vec<u8>, snapshot: &[u8]) {
        self.slots[i].disk = manifest;
        self.restart(i, snapshot, false)
    }
    pub fn running(&self, i: usize) -> bool {
        self.slots[i].node.is_some()
    }
    /// Simulate rejoining with the last signed manifest after disk loss.
    pub fn restart(&mut self, i: usize, snapshot: &[u8], lost: bool) {
        self.stop(i);
        let now = self.time(i);
        // As the product: a new random seed at every start, here derived
        // from the simulation seed.
        self.starts += 1;
        let mut rng = SimRng::derive(self.seed, 1 << 32 | self.starts);
        let mut seed = [0; 32];
        for c in seed.chunks_mut(8) {
            c.copy_from_slice(&rng.next_u64().to_be_bytes())
        }
        let s = &mut self.slots[i];
        if lost {
            s.bound = 0;
        }
        let cfg = Config {
            key: key(i),
            roots: roots(&s.disk),
            seed,
            addrs: vec![s.addr],
            bootstrap: vec![addr(0)],
            debug: true,
            floor: 0,
        };
        let mut node = Node::start(cfg, &s.disk, snapshot, s.bound, now).unwrap();
        node.subscriptions(now, s.subs.clone());
        self.obs
            .manifests
            .entry((i, node.db.manifest.serial))
            .or_insert(self.now);
        for r in node
            .db
            .records
            .values()
            .filter(|r| r.flags & 2 != 0 && r.flags & 1 == 0 && r.expires > now.unix)
        {
            self.obs.deliveries.entry((i, r.hash)).or_insert(self.now);
        }
        if s.adversary.is_some() {
            node.tap()
        }
        s.node = Some(node);
        self.drain(i);
    }
    /// The MQTT clients of node i now subscribe to `filters`, each with a
    /// member ID in hex, `+` or a lone `#` as the first level.
    pub fn subscribe(&mut self, i: usize, filters: &[&str]) {
        let t = self.time(i);
        self.slots[i].subs = filters.iter().map(|f| f.to_string()).collect();
        let subs = self.slots[i].subs.clone();
        if let Some(n) = self.slots[i].node.as_mut() {
            n.subscriptions(t, subs);
            self.drain(i)
        }
    }
    fn push(&mut self, at: Time, event: Event) {
        self.sequence += 1;
        self.events.push(at, self.sequence, event)
    }
    pub fn schedule(&mut self, at: Time, action: Action) {
        assert!(at >= self.now);
        self.push(at, Event::Admin(action))
    }
    pub fn partition(&mut self, split: usize, up: bool) {
        for (i, row) in self.links.iter_mut().enumerate() {
            for (j, l) in row.iter_mut().enumerate() {
                if (i < split) != (j < split) {
                    l.up = up
                }
            }
        }
    }
    pub fn set_cpu(&mut self, i: usize, rate: Option<f64>) {
        assert!(rate.is_none_or(|r| r > 0.));
        self.slots[i].cpu.rate = rate;
        self.slots[i].cpu.busy_until = self.now as f64;
        self.cpu_run(i)
    }
    fn cpu_run(&mut self, i: usize) {
        loop {
            let now = self.now as f64;
            let cpu = &mut self.slots[i].cpu;
            if cpu.queue.is_empty() {
                break;
            }
            if cpu.busy_until > now {
                let at = cpu.busy_until.ceil() as u64;
                self.push(at, Event::Cpu(i));
                break;
            }
            let (src, b) = cpu.queue.pop_front().unwrap();
            let available = INPUT_QUEUE - cpu.queue.len();
            cpu.busy_until += 1000. / cpu.rate.unwrap_or(f64::INFINITY);
            self.slots[i].node.as_mut().unwrap().input_free = available;
            self.udp(i, src, &b)
        }
    }
    pub fn udp(&mut self, i: usize, src: SocketAddr, b: &[u8]) {
        let t = self.time(i);
        if let Some(node) = self.slots[i].node.as_mut() {
            node.udp(t, src, b);
            self.drain(i)
        }
    }
    /// The route MTU node i's host finds for `to`: the link's, MTU_MIN for
    /// an address no node has.
    fn route_mtu(&self, i: usize, to: SocketAddr) -> usize {
        (self.slots.iter().position(|s| s.addr == to))
            .map_or(MTU_MIN, |j| self.links[i][j].mtu)
            .clamp(MTU_MIN, MTU_MAX)
    }
    fn send(&mut self, i: usize, to: SocketAddr, b: Vec<u8>) {
        let Some(j) = self.slots.iter().position(|s| s.addr == to) else {
            self.obs.bytes[i][b[1] as usize] += b.len() as u64;
            return;
        };
        let link = self.links[i][j];
        // As the kernel: a datagram above the route MTU is not sent and the
        // host probes the route again.
        if b.len() > link.mtu {
            let t = self.time(i);
            let mtu = self.route_mtu(i, to);
            self.slots[i].node.as_mut().unwrap().route_mtu(t, to, mtu);
            return;
        }
        self.obs.bytes[i][b[1] as usize] += b.len() as u64;
        if !link.up || link.lost(&mut self.bad[i][j], &mut self.rng) {
            return;
        }
        let src = self.addr(i);
        let dst = &mut self.slots[j];
        let mut at = self.now;
        if dst.bps != 0 {
            dst.wire_us =
                dst.wire_us.max(self.now * 1000) + (8_000_000 * b.len() as u64).div_ceil(dst.bps);
            at = dst.wire_us.div_ceil(1000);
        }
        at += self.rng.range(link.latency.0, link.latency.1);
        if self.rng.chance(link.duplicate) {
            self.push(at + 1, Event::Udp(src, j, to, b.clone()))
        }
        self.push(at, Event::Udp(src, j, to, b))
    }
    fn drain(&mut self, i: usize) {
        loop {
            self.commands(i);
            if !self.tamper(i) {
                break;
            }
        }
        // As the product: the manifest is saved, the node stops.
        if self.node(i).excluded() {
            self.stop(i)
        }
    }
    fn commands(&mut self, i: usize) {
        let t = self.time(i);
        loop {
            let s = &mut self.slots[i];
            let n = s.node.as_mut().unwrap();
            if n.out.is_empty() {
                break;
            }
            self.obs.max_queue[i] = self.obs.max_queue[i].max(n.queue_len());
            for cmd in std::mem::take(&mut n.out) {
                match cmd {
                    Command::ReserveSeq(bound) => {
                        self.slots[i].bound = bound;
                        self.slots[i].node.as_mut().unwrap().reserved(t, bound);
                    }
                    Command::SaveManifest(bytes) => {
                        self.slots[i].disk = bytes.to_vec();
                        self.obs
                            .manifests
                            .entry((i, self.node(i).db.manifest.serial))
                            .or_insert(self.now);
                    }
                    Command::Deliver(r) => {
                        self.obs.deliveries.entry((i, r.hash)).or_insert(self.now);
                    }
                    Command::Log(mut log) => {
                        if self.logging {
                            log["node"] = i.into();
                            self.obs.logs.push(log)
                        }
                    }
                    Command::SendUdp(to, b) => self.send(i, to, b),
                    Command::Probe(to) => {
                        let mtu = self.route_mtu(i, to);
                        self.slots[i].node.as_mut().unwrap().route_mtu(t, to, mtu)
                    }
                }
            }
        }
    }
    pub fn publish(
        &mut self,
        i: usize,
        target: usize,
        path: &str,
        value: &[u8],
        ttl: Option<u32>,
    ) -> Check<()> {
        let t = self.time(i);
        let id = rtsk_core::id::id(key(target).verifying_key().as_bytes());
        let res = self.slots[i]
            .node
            .as_mut()
            .unwrap()
            .publish(t, id, path, value, &[], true, ttl);
        self.drain(i);
        res
    }
    pub fn act(&mut self, a: Action) {
        match a {
            Action::Load(i, b) => {
                let t = self.time(i);
                self.slots[i].node.as_mut().unwrap().load(t, &b).unwrap();
                self.drain(i)
            }
            Action::Partition(split, up) => self.partition(split, up),
            Action::Address(i, a) => {
                let t = self.time(i);
                self.slots[i].addr = a;
                self.slots[i].node.as_mut().unwrap().addrs(t, vec![a]);
                self.drain(i)
            }
            Action::Stop(i) => self.stop(i),
            Action::Restart(i, snapshot, lost) => self.restart(i, &snapshot, lost),
            Action::Cpu(i, rate) => self.set_cpu(i, rate),
        }
    }
    pub fn run(&mut self, duration: Time) {
        let end = self.now + duration;
        while self.tick.min(self.events.peek_time().unwrap_or(Time::MAX)) <= end {
            if self.events.peek_time().is_none_or(|at| at > self.tick) {
                self.now = self.tick;
                self.tick += ACK_DELAY;
                for i in 0..self.slots.len() {
                    let t = self.time(i);
                    if let Some(n) = &mut self.slots[i].node {
                        n.tick(t);
                        self.drain(i);
                        self.attack(i)
                    }
                }
            } else {
                let (t, _, e) = self.events.pop().unwrap();
                self.now = t;
                match e {
                    Event::Admin(a) => self.act(a),
                    Event::Cpu(i) => self.cpu_run(i),
                    Event::Udp(src, j, to, b) => {
                        let s = &mut self.slots[j];
                        if s.node.is_none() || s.addr != to {
                            continue;
                        }
                        if s.cpu.queue.len() >= INPUT_QUEUE {
                            self.obs.input_drops[j] += 1;
                            continue;
                        }
                        let idle = s.cpu.queue.is_empty();
                        s.cpu.queue.push_back((src, b));
                        if idle {
                            s.cpu.busy_until = s.cpu.busy_until.max(t as f64);
                            self.cpu_run(j)
                        }
                    }
                }
            }
        }
        self.now = end;
    }
    /// The hash trees of all running nodes are equal.
    pub fn converged(&self) -> bool {
        let mut iter = self
            .slots
            .iter()
            .filter_map(|s| s.node.as_ref())
            .map(|n| n.tree_root());
        let first = iter.next();
        iter.all(|m| Some(m) == first)
    }
}
