use super::*;
use crate::{
    manifest::{Member, Rule},
    session::Session,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
pub(crate) fn addr(i: u8) -> SocketAddr {
    ([10, 1, 1, i], 7400).into()
}
/// An event at `t` milliseconds on both clocks: the monotonic one and,
/// in seconds, the wall clock.
pub(crate) fn ms(t: u64) -> Now {
    Now {
        mono: t,
        unix: t / 1000,
    }
}
pub(crate) fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
}
static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
/// Datagrams a test forges from a member in the receiver's current
/// session with it (see [`session`]), with fresh counters.
pub(crate) trait Seal {
    fn to(&self, n: &Node, from: Id) -> Vec<u8>;
}
impl Seal for Msg {
    fn to(&self, n: &Node, from: Id) -> Vec<u8> {
        let s = (n.net.links.get(&from))
            .and_then(|l| l.session.as_ref())
            .expect("a session with the sender");
        let c = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.encode(from, s.tag, c, &s.recv)
    }
}
/// The same confirmed session on both sides, without a handshake.
pub(crate) fn linked(a: &mut Node, b: &mut Node) {
    session(a, b.db.own);
    let (init, resp) = ([7; 16], [8; 16]);
    let keys = b.net.keys.session(&a.db.own, &init, &resp).unwrap();
    let link = b.net.links.entry(a.db.own).or_default();
    link.session = Some(Session::new(&init, &resp, keys, true));
    link.series = None;
}
/// A confirmed session of `n` with member `from`, as after a handshake
/// `from` started, without a route and without a series of `n`.
pub(crate) fn session(n: &mut Node, from: Id) {
    let (init, resp) = ([7; 16], [8; 16]);
    let keys = n.net.keys.session(&from, &resp, &init).unwrap();
    let link = n.net.links.entry(from).or_default();
    link.session = Some(Session::new(&init, &resp, keys, true));
    link.series = None;
}
pub(crate) fn pair() -> (Node, Node) {
    starting_pair()
}
/// Two fresh nodes inside their startup window.
pub(crate) fn starting_pair() -> (Node, Node) {
    let mut m = crate::db::tests::fixture().0.manifest;
    m.nodes[0].addr.push(addr(1));
    m.nodes.push(Member {
        name: "other".into(),
        key: hex(key(3).verifying_key().as_bytes()),
        tags: vec![],
        addr: vec![addr(3)],
        accept_to: vec![],
    });
    let start = |i| {
        let mut n = Node::start(
            Config {
                key: key(i),
                roots: m.root_keys.clone(),
                seed: [1; 32],
                addrs: vec![addr(i)],
                bootstrap: vec![],
                debug: true,
                floor: 0,
            },
            &m.sign(&key(2)).unwrap(),
            &[],
            // A seq file of an earlier run: own sequences do not start at one.
            1000,
            ms(10000),
        )
        .unwrap();
        assert!(n.db.records.is_empty());
        n.reserved(ms(10000), 11024);
        n
    };
    (start(1), start(3))
}
/// The snapshot without the wall time and the checksum, which change with
/// the clock alone.
pub(crate) fn replica(n: &Node) -> Vec<u8> {
    let mut b = n.snapshot();
    b.truncate(b.len() - 32);
    b.drain(9..17);
    b
}
/// The route MTU `pump` answers probes with.
pub(crate) const ROUTE: usize = 1472;
pub(crate) fn pump(a: &mut Node, b: &mut Node, t: u64) {
    for i in 0..20 {
        for reverse in [false, true] {
            let (x, y) = if reverse {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            x.tick(ms(t + i * 20));
            for cmd in std::mem::take(&mut x.out) {
                match cmd {
                    Command::SendUdp(_, bytes) => y.udp(ms(t + i * 20), x.cfg.addrs[0], &bytes),
                    // The route MTU of an Ethernet link.
                    Command::Probe(to) => x.route_mtu(ms(t + i * 20), to, ROUTE),
                    _ => {}
                }
            }
        }
    }
}
/// The default sync period.
pub(crate) const PERIOD: u64 = 60_000;
/// An authenticated datagram that asks for nothing: an ACK without ranges.
pub(crate) fn hello() -> Msg {
    Msg::Ack(vec![], 8)
}
/// The tag of a node's current session with `peer`.
pub(crate) fn tag(n: &Node, peer: Id) -> Tag {
    n.net.links[&peer].session.as_ref().unwrap().tag
}
#[test]
fn delivery_and_sessions() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    // One handshake: both sides hold the same confirmed session.
    let t = tag(&a, b.db.own);
    assert_eq!(tag(&b, a.db.own), t);
    assert!(a.ready(b.db.own) && b.ready(a.db.own));
    a.publish(ms(11000), a.db.own, "x", &[8; 8000], &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 11000);
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), [8; 8000]);
    assert_eq!(tag(&a, b.db.own), t);
    let sum = hello();
    let drops = |n: &Node, k: &str| n.diag.get(&format!("drop.{k}")).copied().unwrap_or(0);
    let (mac, session, replay) = (drops(&b, "mac"), drops(&b, "session"), drops(&b, "replay"));
    // The static pair key or no key: `mac`; another tag: `session`.
    let s = crate::pair::shared(&key(1), &key(3).verifying_key()).unwrap();
    let static_key = crate::pair::key(&s, a.db.own, b.db.own);
    for k in [static_key, [9; 32]] {
        b.udp(ms(12000), addr(1), &sum.encode(a.db.own, t, 1 << 40, &k));
    }
    assert_eq!(drops(&b, "mac"), mac + 2);
    let mut other = t;
    other[0] ^= 1;
    b.udp(
        ms(12000),
        addr(1),
        &sum.encode(a.db.own, other, 1 << 40, &static_key),
    );
    assert_eq!(drops(&b, "session"), session + 1);
    let x = sum.to(&b, a.db.own);
    b.udp(ms(12001), addr(1), &x);
    b.udp(ms(12002), addr(1), &x);
    assert_eq!(drops(&b, "replay"), replay + 1);
    assert!(
        sent(&mut b)
            .iter()
            .all(|(_, d)| d[1] != RESP && d[1] != INIT)
    );
}
/// Exchange datagrams for `span` ms with a tick every 20 ms, losing about 5% of
/// them in each direction.
pub(crate) fn lossy(a: &mut Node, b: &mut Node, t: u64, span: u64, mut seed: u64) {
    for i in 0..span / 20 {
        for reverse in [false, true] {
            let (x, y) = if reverse {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            x.tick(ms(t + i * 20));
            for (_, bytes) in sent(x) {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                if !(seed >> 33).is_multiple_of(20) {
                    y.udp(ms(t + i * 20), x.cfg.addrs[0], &bytes)
                }
            }
        }
    }
}
pub(crate) fn without_b(a: &Node, serial: u64) -> (Vec<u8>, Member) {
    let mut m = a.db.manifest.clone();
    let other = m.nodes.pop().unwrap();
    m.serial = serial;
    (m.sign(&key(2)).unwrap(), other)
}
pub(crate) fn readmit(a: &Node, other: Member, serial: u64) -> Vec<u8> {
    let mut m = a.db.manifest.clone();
    m.nodes.push(other);
    m.serial = serial;
    m.sign(&key(2)).unwrap()
}
/// More numbered datagrams in each direction than a receive window holds:
/// a hole in either window would stall delivery as `window`.
pub(crate) fn flood(a: &mut Node, b: &mut Node, t: u64) {
    let n = INPUT_QUEUE as u64 + 100;
    for i in 0..n {
        let t = t + i * 20;
        for x in [&mut *a, &mut *b] {
            x.reserved(ms(t), x.db.next + 1024)
        }
        a.publish(ms(t), a.db.own, "flood", &i.to_be_bytes(), &[], true, None)
            .unwrap();
        b.publish(ms(t), b.db.own, "flood", &i.to_be_bytes(), &[], true, None)
            .unwrap();
        for reverse in [false, true] {
            let (x, y) = if reverse {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            x.tick(ms(t));
            for (_, bytes) in sent(x) {
                y.udp(ms(t), x.cfg.addrs[0], &bytes)
            }
        }
    }
    pump(a, b, t + n * 20);
    let last = (n - 1).to_be_bytes();
    assert_eq!(b.db.get(a.db.own, "flood").unwrap().value(), last);
    assert_eq!(a.db.get(b.db.own, "flood").unwrap().value(), last);
    for x in [&*a, &*b] {
        assert!(!x.diag.contains_key("drop.window"), "{:?}", x.diag);
    }
}
/// Both nodes are members again and exchange writes both ways.
pub(crate) fn both_ways(a: &mut Node, b: &mut Node, t: u64) {
    assert!(b.db.members.contains_key(&b.db.own));
    a.publish(ms(t), a.db.own, "from-a", b"1", &[], true, None)
        .unwrap();
    b.publish(ms(t), b.db.own, "from-b", b"2", &[], true, None)
        .unwrap();
    pump(a, b, t);
    assert_eq!(b.db.get(a.db.own, "from-a").unwrap().value(), b"1");
    assert_eq!(a.db.get(b.db.own, "from-b").unwrap().value(), b"2");
}
/// A removed member gets nothing, not even its removal: no datagram and no
/// retry goes to it, and its datagrams drop as `member` without reply.
#[test]
fn a_removed_member_gets_nothing() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (bytes, _) = without_b(&a, 2);
    a.load(ms(11000), &bytes).unwrap();
    let peer = b.db.own;
    assert!(!a.net.peers.contains_key(&peer) && a.net.keys.recv(&peer).is_none());
    let mut to_b = 0;
    for t in (11000..11000 + 2 * PERIOD).step_by(20) {
        a.tick(ms(t));
        to_b += sent(&mut a).iter().filter(|(to, _)| *to == addr(3)).count();
    }
    assert_eq!(to_b, 0);
    // B keeps running on the old manifest; A drops whatever it sends.
    b.tick(ms(11000 + PERIOD * 2));
    let from_b = sent(&mut b);
    assert!(!from_b.is_empty());
    for (_, bytes) in from_b {
        a.udp(ms(11000 + PERIOD * 2), addr(3), &bytes)
    }
    assert!(a.diag["drop.member"] > 0);
    assert!(sent(&mut a).is_empty() && !a.net.peers.contains_key(&peer));
    assert_eq!(b.db.manifest.serial, 1);
}
/// A core runs only as a member: a start with a manifest that does not
/// name the own node fails.
#[test]
fn start_without_the_own_node_fails() {
    let (a, b) = pair();
    let (bytes, _) = without_b(&a, 2);
    let cfg = Config {
        key: key(3),
        roots: b.cfg.roots.clone(),
        seed: [2; 32],
        addrs: vec![addr(3)],
        bootstrap: vec![],
        debug: true,
        floor: 0,
    };
    let e = Node::start(cfg, &bytes, &b.snapshot(), 1, ms(12000)).err();
    assert_eq!(e, Some(Reason::Excluded));
    assert_eq!(Reason::Excluded.as_str(), "not a member, run rtsk join");
}
/// `manifest-load` of the own removal saves the manifest and asks the host
/// to stop; the node starts again only with a manifest that names it, and
/// then rejoins.
#[test]
fn loading_the_own_removal_persists_and_stops() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    b.publish(ms(10100), b.db.own, "kept", b"1", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 10100);
    let snapshot = b.snapshot();
    let (bytes, other) = without_b(&a, 2);
    a.load(ms(11000), &bytes).unwrap();
    b.out.clear();
    b.load(ms(11000), &bytes).unwrap();
    assert!(b.excluded() && !a.excluded());
    let saved = |c: &Command| matches!(c, Command::SaveManifest(m) if **m == *bytes);
    assert!(b.out.iter().any(saved));
    let roots = a.cfg.roots.clone();
    let restart = |manifest: &[u8], t| {
        let cfg = Config {
            key: key(3),
            roots: roots.clone(),
            seed: [2; 32],
            addrs: vec![addr(3)],
            bootstrap: vec![],
            debug: true,
            floor: 0,
        };
        Node::start(cfg, manifest, &snapshot, 11024, ms(t))
    };
    assert_eq!(restart(&bytes, 12000).err(), Some(Reason::Excluded));
    // Readmission: `rtsk join` brings a newer manifest that names it.
    let back = readmit(&a, other, 3);
    a.load(ms(13000), &back).unwrap();
    let mut b = restart(&back, 13000).unwrap();
    b.reserved(ms(13000), 13024);
    pump(&mut a, &mut b, 13000);
    assert!(b.db.get(b.db.own, "kept").is_some());
    both_ways(&mut a, &mut b, 14000);
}
/// B never learned of its removal and kept its IDs; A continues its own and
/// follows B's when B is readmitted.
#[test]
fn a_silent_removed_member_is_readmitted() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    // B writes enough that both sides' datagram IDs are well past one.
    for i in 0..40 {
        a.publish(ms(10500), a.db.own, &format!("a{i}"), b"1", &[], true, None)
            .unwrap();
        b.publish(ms(10500), b.db.own, &format!("b{i}"), b"1", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, 10500 + i * 400);
    }
    let (bytes, other) = without_b(&a, 2);
    a.load(ms(30000), &bytes).unwrap();
    let mut to_b = 0;
    for t in (30000..50000).step_by(20) {
        a.tick(ms(t));
        to_b += sent(&mut a).iter().filter(|(to, _)| *to == addr(3)).count();
    }
    assert_eq!(to_b, 0);
    let peer = b.db.own;
    assert!(!a.net.peers.contains_key(&peer) && a.net.keys.recv(&peer).is_none());
    assert!(a.net.links[&peer].session.is_none());
    assert_eq!(b.db.manifest.serial, 1);
    a.load(ms(50000), &readmit(&a, other, 3)).unwrap();
    pump(&mut a, &mut b, 50000);
    assert_eq!(b.db.manifest.serial, 3);
    both_ways(&mut a, &mut b, 51000);
    flood(&mut a, &mut b, 52000);
}
#[test]
fn a_removed_member_that_restarted_is_readmitted() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    for i in 0..40 {
        a.publish(ms(10500), a.db.own, &format!("a{i}"), b"1", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, 10500 + i * 400);
    }
    let (bytes, other) = without_b(&a, 2);
    a.load(ms(30000), &bytes).unwrap();
    for t in (30000..50000).step_by(20) {
        a.tick(ms(t));
        sent(&mut a);
    }
    // B was off during its removal and starts again with a new seed.
    let cfg = Config {
        key: key(3),
        roots: b.cfg.roots.clone(),
        seed: [2; 32],
        addrs: vec![addr(3)],
        bootstrap: vec![],
        debug: true,
        floor: 0,
    };
    let raw = b.db.signed.raw.clone();
    let mut b = Node::start(cfg, &raw, &b.snapshot(), 1, ms(50000)).unwrap();
    b.reserved(ms(50000), 60000);
    a.load(ms(50000), &readmit(&a, other, 3)).unwrap();
    pump(&mut a, &mut b, 50000);
    assert_eq!(b.db.manifest.serial, 3);
    both_ways(&mut a, &mut b, 51000);
    flood(&mut a, &mut b, 52000);
}
#[test]
fn readmission_right_after_a_removal() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (bytes, other) = without_b(&a, 2);
    a.load(ms(11000), &bytes).unwrap();
    sent(&mut a);
    a.load(ms(11001), &readmit(&a, other, 3)).unwrap();
    pump(&mut a, &mut b, 11002);
    assert_eq!(b.db.manifest.serial, 3);
    both_ways(&mut a, &mut b, 12000);
}
#[test]
fn readmission_after_a_lossy_removal() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (bytes, other) = without_b(&a, 2);
    a.load(ms(11000), &bytes).unwrap();
    lossy(&mut a, &mut b, 11000, 10000, 11);
    assert_eq!(b.db.manifest.serial, 1);
    a.load(ms(21000), &readmit(&a, other, 3)).unwrap();
    lossy(&mut a, &mut b, 21000, 10000, 13);
    both_ways(&mut a, &mut b, 31000);
}
#[test]
fn a_remote_write_needs_a_rule_of_the_target() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let next = a.db.next;
    assert_eq!(
        a.publish(ms(16000), b.db.own, "x", b"before", &[], true, None),
        Err(Reason::Acl)
    );
    assert_eq!(a.db.next, next);
    let mut m = a.db.manifest.clone();
    m.nodes[1].accept_to.push(Rule {
        from: vec!["node".into()],
        paths: vec!["+".into()],
    });
    m.serial = 2;
    a.load(ms(17000), &m.sign(&key(2)).unwrap()).unwrap();
    pump(&mut a, &mut b, 17000);
    // The full property budget: the target adds nothing to the request.
    let mut props = vec![4];
    props.extend(((PROPS_MAX - 3) as u16).to_be_bytes());
    props.resize(PROPS_MAX, 1);
    a.publish(ms(18000), b.db.own, "x", b"after", &props, true, None)
        .unwrap();
    // Only the path the rule names.
    assert_eq!(
        a.publish(ms(18000), b.db.own, "x/y", b"deep", &[], true, None),
        Err(Reason::Acl)
    );
    pump(&mut a, &mut b, 18000);
    // The request stays a record of A; B signs nothing for it.
    let path = format!("_to/{}/x", hex(&b.db.own));
    let r = b.db.get(a.db.own, &path).unwrap();
    assert_eq!((r.value(), r.props()), (&b"after"[..], &props[..]));
    assert!(b.db.get(b.db.own, "x").is_none());
}
#[test]
fn requests_count_in_the_sender_quota() {
    let (mut a, mut b) = p4_pair();
    a.publish(ms(17000), a.db.own, "own", b"v", &[], true, None)
        .unwrap();
    for i in 1..QUOTA_TOPICS {
        a.publish(ms(17000), b.db.own, &format!("r{i}"), b"v", &[], true, None)
            .unwrap();
    }
    assert_eq!(
        a.publish(ms(17000), b.db.own, "more", b"v", &[], true, None),
        Err(Reason::Quota)
    );
    assert_eq!(
        a.publish(ms(17000), a.db.own, "more", b"v", &[], true, None),
        Err(Reason::Quota)
    );
    pump(&mut a, &mut b, 17000);
    let held = b.db.index[&a.db.own].values();
    assert_eq!(held.filter(|p| p.as_str() != "_node").count(), QUOTA_TOPICS);
}
/// The manifest comes from the trust file only: the snapshot holds none and
/// restores into whatever manifest the host passes.
#[test]
fn a_snapshot_holds_no_manifest() {
    let (a, b) = pair();
    let snap = a.snapshot();
    let raw = &a.db.signed.raw[..];
    assert!(!snap.windows(raw.len()).any(|w| w == raw));
    let mut cfg = a.cfg;
    let mut m = a.db.manifest;
    let root = key(5);
    m.root_keys.push(hex(root.verifying_key().as_bytes()));
    m.serial += 1;
    cfg.roots = m.root_keys.clone();
    let disk = m.sign(&root).unwrap();
    let mut n = Node::start(cfg, &disk, &snap, 11024, ms(20000)).unwrap();
    assert_eq!(n.db.manifest.serial, 2);
    assert_eq!(n.db.next, 11024);
    n.reserved(ms(20000), 12048);
    assert_eq!(n.db.get(n.db.own, "_node").unwrap().seq, 11024);
    assert!(n.db.members.contains_key(&b.db.own))
}
#[test]
fn bootstrap_with_no_member_endpoints() {
    let (a, b) = pair();
    let mut m = a.db.manifest;
    for node in &mut m.nodes {
        node.addr.clear()
    }
    let bytes = m.sign(&key(2)).unwrap();
    let start = |mut cfg: Config| {
        cfg.bootstrap = vec![addr(1)];
        let mut n = Node::start(cfg, &bytes, &[], 1, ms(10000)).unwrap();
        n.reserved(ms(10000), 11024);
        n
    };
    let mut a = start(a.cfg);
    let mut b = start(b.cfg);
    pump(&mut a, &mut b, 10000);
    a.publish(ms(11000), a.db.own, "x", b"bootstrap", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 11000);
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), b"bootstrap");
}
#[test]
fn diagnostic_events() {
    let (mut a, b) = pair();
    session(&mut a, b.db.own);
    let t = tag(&a, b.db.own);
    a.udp(ms(12000), addr(3), &[2]);
    let sum = hello();
    a.udp(ms(12001), addr(3), &sum.encode(b.db.own, t, 1, &[0; 32]));
    a.udp(
        ms(12001),
        addr(3),
        &sum.encode(b.db.own, [0; 4], 1, &[0; 32]),
    );
    a.udp(ms(12002), addr(7), &sum.encode([7; 16], t, 1, &[0; 32]));
    let replayed = sum.to(&a, b.db.own);
    a.udp(ms(12003), addr(3), &replayed);
    a.udp(ms(12003), addr(3), &replayed);
    assert_eq!(a.load(ms(12003), &[]), Err(Reason::Format));
    for reason in ["version", "mac", "member", "replay", "format", "session"] {
        assert_eq!(a.status(ms(12003))["diag"][format!("drop.{reason}")], 1);
        assert!(a.out.iter().any(|c|matches!(c,Command::Log(row) if row["event"]=="drop"&&row["reason"]==reason&&row["t"].is_u64())));
    }
}

#[test]
fn equal_serial_is_independent_of_arrival_order() {
    let (mut a, mut b) = pair();
    let mut m = a.db.manifest.clone();
    m.serial += 1;
    let first = m.sign(&key(2)).unwrap();
    m.nodes[1].tags.push("relay".into());
    let other = m.sign(&key(2)).unwrap();
    a.load(ms(12000), &first).unwrap();
    b.load(ms(12000), &other).unwrap();
    let _ = a.load(ms(12001), &other);
    let _ = b.load(ms(12001), &first);
    assert_eq!(a.db.signed.raw, b.db.signed.raw);
    assert_eq!(a.db.signed.hash, hash(&first).min(hash(&other)));
}

#[test]
fn short_replacement_becomes_a_signed_tombstone() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    a.publish(ms(11000), a.db.own, "x", b"old", &[], true, Some(864000))
        .unwrap();
    a.publish(ms(12000), a.db.own, "x", b"new", &[], true, Some(1))
        .unwrap();
    pump(&mut a, &mut b, 12000);
    pump(&mut a, &mut b, 21000);
    for n in [&a, &b] {
        let r = n.db.get(a.db.own, "x").unwrap();
        assert_eq!(r.flags, 3);
        assert!(r.value().is_empty());
        assert!(r.verify(key(1).verifying_key().as_bytes()));
    }
}

pub(crate) fn sent(n: &mut Node) -> Vec<(SocketAddr, Vec<u8>)> {
    std::mem::take(&mut n.out)
        .into_iter()
        .filter_map(|c| match c {
            Command::SendUdp(to, bytes) => Some((to, bytes)),
            _ => None,
        })
        .collect()
}
#[test]
fn an_unknown_sender_gets_no_reply() {
    // D-15: neither a datagram nor an INIT of an unknown ID, or of the node
    // itself, is answered.
    let (mut a, _) = pair();
    a.out.clear();
    let outsider = hello().encode([4; 16], [1; 4], 1, &[0; 32]);
    let init = Msg::Init([1; 16]).encode([4; 16], [0; 4], 0, &[0; 32]);
    let own = Msg::Init([1; 16]).encode(a.db.own, [0; 4], 0, &[0; 32]);
    for t in [11000, 12000] {
        for d in [&outsider, &init, &own] {
            a.udp(ms(t), addr(8), d);
        }
    }
    assert!(sent(&mut a).is_empty());
    assert_eq!(a.diag["drop.member"], 6);
    assert!(a.net.links.values().all(|l| l.session.is_none()));
}
proptest::proptest! {
#[test]
fn forged_datagrams_preserve_the_replica(kind in 1u8..=10, real in proptest::prelude::any::<bool>(), tag_bytes in proptest::prelude::any::<[u8; 4]>(), body in proptest::collection::vec(proptest::prelude::any::<u8>(),0..1200)){
    let(mut a,b)=pair();
    session(&mut a, b.db.own);
    let before=(replica(&a), a.net.links[&b.db.own].switched, tag(&a, b.db.own), a.net.learned.clone());
    let t = if real { tag(&a, b.db.own) } else { tag_bytes };
    let mut packet=hello().encode(b.db.own,t,1,&[0;32]);
    packet[1]=kind;
    packet.truncate(PREFIX);
    packet.extend(body);
    a.udp(ms(11000),addr(99),&packet);
    proptest::prop_assert_eq!((replica(&a), a.net.links[&b.db.own].switched, tag(&a, b.db.own), a.net.learned.clone()),before);
}
}

proptest::proptest! {
    #[test]
    fn sync_recovers_random_overwrites_after_reordering_and_loss(
        timeline in proptest::collection::vec((0u8..8,proptest::prelude::any::<u8>(),proptest::prelude::any::<bool>()),1..32)
    ){
        let (mut a,mut b)=pair();
        let mut delivered=vec![];
        for (i,(topic,order,arrived)) in timeline.into_iter().enumerate(){
            let path=format!("value/{topic}");
            a.publish(ms(11000),a.db.own,&path,&[i as u8],&[],true,None).unwrap();
            if arrived {delivered.push((order,a.db.get(a.db.own,&path).unwrap().clone()))}
        }
        // Model loss before a new session. No direct retransmission
        // survives, so the missing status and values must arrive by sync.
        a.net.peers.clear();
        a.out.clear();
        a.net.links.clear();
        delivered.sort_by_key(|(order,_)|*order);
        for (_,record) in delivered{let _=b.db.accept(record,11);}
        for t in [12000, 12400, 12800] {
            pump(&mut a,&mut b,t);
        }
        proptest::prop_assert_eq!(a.tree_root(),b.tree_root());
        for (topic,r) in &a.db.records{
            if topic.0==a.db.own{
                proptest::prop_assert_eq!(b.db.records.get(topic).map(|v|v.hash),Some(r.hash));
            }
        }
    }
}

#[test]
fn immediate_expiry_keeps_local_sequence_usable() {
    let (mut a, _) = pair();
    let before = a.db.next;
    assert_eq!(
        a.publish(ms(11000), a.db.own, "x", b"now", &[], false, Some(0)),
        Err(Reason::Expired)
    );
    assert_eq!(a.db.next, before);
    a.publish(ms(11000), a.db.own, "x", b"next", &[], false, None)
        .unwrap();
    a.publish(ms(11000), a.db.own, "x", b"", &[], true, Some(0))
        .unwrap();
    assert_eq!(a.db.get(a.db.own, "x").unwrap().flags, 3);
}

pub(crate) fn p4_pair() -> (Node, Node) {
    let (mut a, mut b) = pair();
    let mut m = a.db.manifest.clone();
    m.serial += 1;
    m.nodes[1].accept_to.push(Rule {
        from: vec!["*".into()],
        paths: vec!["+".into()],
    });
    let signed = m.sign(&key(2)).unwrap();
    a.load(ms(11000), &signed).unwrap();
    b.load(ms(11000), &signed).unwrap();
    pump(&mut a, &mut b, 16000);
    (a, b)
}

/// Past NODE_ADDRS the first addresses in the given order are published
/// and a warning names the rest.
#[test]
fn own_status_fits_its_limits() {
    let mut m = crate::db::tests::fixture().0.manifest;
    m.nodes[0].addr.push(addr(1));
    let mut n = Node::start(
        Config {
            key: key(1),
            roots: m.root_keys.clone(),
            seed: [1; 32],
            addrs: (1..=12).map(addr).collect(),
            bootstrap: vec![],
            debug: true,
            floor: 0,
        },
        &m.sign(&key(2)).unwrap(),
        &[],
        1,
        ms(10000),
    )
    .unwrap();
    n.reserved(ms(10000), 11024);
    let s = n.status_of(n.db.own).unwrap();
    assert_eq!(s.addr, (1..=8).map(addr).collect::<Vec<_>>());
    let warned = n.out.iter().any(|c| {
        matches!(c, Command::Log(l) if l["event"] == "addr"
            && l["dropped"] == json!((9..=12).map(addr).collect::<Vec<_>>()))
    });
    assert!(warned);
}
/// The published status holds addr, version and the manifest serial and
/// fits NODE_MAX with eight of the longest addresses; counters, down IDs
/// and the rest stay in the local status reply.
#[test]
fn own_status_holds_addresses_version_and_serial() {
    let (mut a, _, _) = trio();
    let long = |i: u32| -> SocketAddr {
        format!("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:{i:04x}%4294967295]:65535")
            .parse()
            .unwrap()
    };
    let addrs: Vec<_> = (1..=8).map(long).collect();
    for i in 0..400 {
        a.diag.insert(format!("drop.reason{i:04}"), u64::MAX);
    }
    a.addrs(ms(11000), addrs.clone());
    let v: Value = serde_json::from_slice(a.db.get(a.db.own, "_node").unwrap().value()).unwrap();
    let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, ["addr", "manifest", "version"]);
    assert_eq!(v["manifest"], a.db.manifest.serial);
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert!(v.to_string().len() <= NODE_MAX, "{}", v.to_string().len());
    assert_eq!(a.status_of(a.db.own).unwrap().addr, addrs);
    let local = a.status(ms(11000));
    for k in [
        "uptime", "records", "bytes", "members", "down", "diag", "at",
    ] {
        assert!(local.get(k).is_some(), "{k}");
    }
}
/// The status goes out at start and on an address or manifest change,
/// and again once half of its lifetime has passed on the wall clock, not
/// on a period.
#[test]
fn status_republication() {
    let (mut a, _) = pair();
    let seq = |a: &Node| a.db.get(a.db.own, "_node").unwrap().seq;
    let first = seq(&a);
    // A day on the monotonic clock with the wall clock still: nothing.
    a.tick(Now {
        mono: 10000 + 86_400_000,
        unix: 10,
    });
    assert_eq!(seq(&a), first);
    // Just before half of the lifetime on the wall clock: nothing.
    let half = 10 + APP_TTL / 2;
    a.tick(Now {
        mono: 10000 + 86_400_000,
        unix: half - 1,
    });
    assert_eq!(seq(&a), first);
    a.tick(Now {
        mono: 10000 + 86_400_000,
        unix: half,
    });
    let second = seq(&a);
    assert!(second > first);
    a.tick(Now {
        mono: 10000 + 86_400_001,
        unix: half + 1,
    });
    assert_eq!(seq(&a), second);
    // An address change publishes at once; the same addresses do not.
    let now = Now {
        mono: 10000 + 86_400_002,
        unix: half + 2,
    };
    a.addrs(now, vec![addr(1)]);
    assert_eq!(seq(&a), second);
    a.addrs(now, vec![addr(5)]);
    assert!(seq(&a) > second);
}
pub(crate) const REC: u8 = 1;
pub(crate) const FRAG: u8 = 2;
/// Datagram sizes to `to` among the commands of `n`, by type.
pub(crate) fn sizes(n: &Node, to: SocketAddr, kind: u8) -> Vec<usize> {
    (n.out.iter())
        .filter_map(|c| match c {
            Command::SendUdp(x, b) if *x == to && b[1] == kind => Some(b.len()),
            _ => None,
        })
        .collect()
}
pub(crate) fn probes(n: &Node, to: SocketAddr) -> usize {
    (n.out.iter())
        .filter(|c| matches!(c, Command::Probe(x) if *x == to))
        .count()
}
/// Records, fragments and their retries go out at most at the size of the
/// route to the peer's address.
#[test]
fn records_and_fragments_follow_the_route_mtu() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    assert_eq!(a.net.sizes[&addr(3)], Some(ROUTE));
    a.route_mtu(ms(11000), addr(3), 700);
    a.publish(ms(11000), a.db.own, "x", &[7; 1000], &[], true, None)
        .unwrap();
    a.publish(ms(11000), a.db.own, "y", &[8; 300], &[], true, None)
        .unwrap();
    let rec = sizes(&a, addr(3), REC);
    let frag = sizes(&a, addr(3), FRAG);
    assert_eq!(rec.len(), 1);
    assert!(
        frag.len() == 2 && frag.iter().all(|n| *n <= 700),
        "{frag:?}"
    );
    assert!(frag[0] > MTU_MIN);
    pump(&mut a, &mut b, 11000);
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), [7; 1000]);
    // A larger route takes the record whole; the host's value is clamped.
    a.route_mtu(ms(12000), addr(3), 1 << 20);
    assert_eq!(a.net.sizes[&addr(3)], Some(MTU_MAX));
    a.out.clear();
    a.publish(ms(12000), a.db.own, "x", &[9; 1000], &[], true, None)
        .unwrap();
    assert!(sizes(&a, addr(3), FRAG).is_empty() && sizes(&a, addr(3), REC).len() == 1);
}
/// Lose the outstanding REC and FRAGs just before the route shrinks.
/// The new fragments span more than one receive window.
#[test]
fn a_lower_mtu_recuts_the_flight() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let session = tag(&a, b.db.own);
    let big = vec![42; VALUE_MAX];
    a.publish(ms(11000), a.db.own, "x", &[7; 1000], &[], true, None)
        .unwrap();
    a.publish(ms(11000), a.db.own, "y", &big, &[], true, None)
        .unwrap();
    for kind in [REC, FRAG] {
        assert!(sizes(&a, addr(3), kind).iter().any(|&n| n > 700));
    }
    a.out.clear();
    a.route_mtu(ms(11001), addr(3), 700);
    for i in 0..1000 {
        let t = ms(11002 + i * 20);
        a.tick(t);
        for cmd in std::mem::take(&mut a.out) {
            if let Command::SendUdp(_, bytes) = cmd {
                assert!(bytes.len() <= 700);
                b.udp(t, addr(1), &bytes);
            }
        }
        b.tick(t);
        for cmd in std::mem::take(&mut b.out) {
            if let Command::SendUdp(_, bytes) = cmd {
                a.udp(t, addr(3), &bytes);
            }
        }
        assert!(!a.net.peers[&b.db.own].down);
        assert_eq!(tag(&a, b.db.own), session);
        if b.db.get(a.db.own, "y").is_some() {
            break;
        }
    }
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), [7; 1000]);
    assert_eq!(b.db.get(a.db.own, "y").unwrap().value(), big);
}
/// Re-cut more whole records than the receiver can assemble at once.
/// One original already arrived, but its ACK has not come back yet.
#[test]
fn recut_records_do_not_exhaust_assembly_slots() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    for i in 0..6 {
        let t = 11000 + 400 * i;
        a.publish(ms(t), a.db.own, "warm", &[1], &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, t);
    }
    let paths = ["a", "b", "c", "d", "e", "f"];
    a.out.clear();
    for path in paths {
        a.publish(ms(14000), a.db.own, path, &[7; 1000], &[], true, None)
            .unwrap();
    }
    assert_eq!(sizes(&a, addr(3), REC).len(), paths.len());
    for cmd in std::mem::take(&mut a.out) {
        if let Command::SendUdp(_, bytes) = cmd {
            b.udp(ms(14000), addr(1), &bytes);
            break;
        }
    }
    assert!(b.db.get(a.db.own, "a").is_some());
    a.route_mtu(ms(14001), addr(3), 700);
    pump(&mut a, &mut b, 14002);
    for path in paths {
        assert_eq!(b.db.get(a.db.own, path).unwrap().value(), [7; 1000]);
    }
    assert_eq!(b.assembly_bytes(), 0);
}
/// A full copy arrived while another source was sending fragments.
#[test]
fn a_duplicate_fragment_releases_an_open_assembly() {
    let (a, mut b) = pair();
    let r = signed(1, 1, "x", &[7; 1000], 100);
    let frag = Msg::Frag(1, r.hash, r.raw.len() as u32, 0, r.raw[..10].to_vec());
    b.data(a.db.own, &frag).unwrap();
    assert!(b.assembly_bytes() > 0);
    b.ingest(&r.raw).unwrap();
    b.data(a.db.own, &frag).unwrap();
    assert_eq!(b.assembly_bytes(), 0);
}
/// Until the host answers, a peer gets MTU_MIN; an address is asked for
/// once, not per datagram, and an answer for an address the node does not
/// use is ignored.
#[test]
fn the_minimum_until_the_host_answers() {
    let (mut a, mut b) = pair();
    linked(&mut a, &mut b);
    a.route_mtu(ms(10000), addr(9), 1400);
    assert!(!a.net.sizes.contains_key(&addr(9)));
    for i in 0..4 {
        a.publish(
            ms(10000),
            a.db.own,
            &format!("x{i}"),
            &[7; 1000],
            &[],
            true,
            None,
        )
        .unwrap();
    }
    a.tick(ms(10000));
    let all = sizes(&a, addr(3), REC).len() + sizes(&a, addr(3), FRAG).len();
    assert_eq!(all, CWND_INIT);
    assert!((a.out.iter()).all(|c| !matches!(c, Command::SendUdp(_, b) if b.len() > MTU_MIN)));
    assert_eq!(probes(&a, addr(3)), 1);
    // A later route change (ADDR_CHECK or EMSGSIZE) lowers the size.
    a.route_mtu(ms(10000), addr(3), 1200);
    a.route_mtu(ms(10000), addr(3), 900);
    assert_eq!(a.size(addr(3)), 900);
    assert_eq!(probes(&a, addr(3)), 1);
}
/// A roaming member leaves no size behind for each source it used.
#[test]
fn a_roaming_member_leaves_no_sizes() {
    let (mut a, b) = pair();
    let (x, y) = (addr(7), addr(8));
    a.learn(b.db.own, x);
    a.size(x);
    a.size(addr(3));
    a.learn(b.db.own, y);
    assert!(!a.net.sizes.contains_key(&x) && a.net.sizes.contains_key(&addr(3)));
}
/// Every node accepts datagrams up to MTU_MAX, whatever its own routes.
#[test]
fn a_datagram_above_the_route_mtu_is_accepted() {
    let (mut a, _, victim) = trio();
    let r = signed(4, 1, "big", &[1; 900], 100);
    let packet = Msg::Rec(1, vec![r.raw.to_vec()]).to(&a, victim);
    assert!(packet.len() > MTU_MIN);
    a.udp(ms(10100), addr(4), &packet);
    assert!(a.db.get(victim, "big").is_some());
}
#[test]
fn own_status_keeps_eight_long_addresses() {
    let (mut a, _, _) = trio();
    let long = |i: u16| -> SocketAddr {
        format!("[2001:db8:aaaa:bbbb:cccc:dddd:eeee:{i:04x}]:7400")
            .parse()
            .unwrap()
    };
    let addrs: Vec<_> = (1..=8).map(long).collect();
    a.addrs(ms(11000), addrs.clone());
    let r = a.db.get(a.db.own, "_node").unwrap().clone();
    let s: crate::db::Status = serde_json::from_slice(r.value()).unwrap();
    assert_eq!(s.addr, addrs);
    assert!(
        !a.out
            .iter()
            .any(|c| matches!(c, Command::Log(l) if l["event"] == "addr"))
    );
}
#[test]
fn a_status_with_too_many_addresses_is_refused() {
    let (mut a, _, victim) = trio();
    let from: SocketAddr = ([10, 9, 9, 9], 7400).into();
    let status = |n: usize| {
        let mut addr: Vec<String> = vec![format!("\"{from}\"")];
        addr.extend((1..n).map(|i| format!("\"10.8.0.{i}:1\"")));
        format!(
            r#"{{"addr":[{}],"version":"0","manifest":1}}"#,
            addr.join(",")
        )
    };
    let send = |a: &mut Node, seq, value: String| {
        let r = signed(4, seq, "_node", value.as_bytes(), 100);
        let m = Msg::Rec(seq as u32, vec![r.raw.to_vec()]).to(a, victim);
        a.udp(ms(10100 + seq), from, &m);
    };
    send(&mut a, 1, status(9));
    assert_eq!(a.diag["drop.format"], 1);
    assert!(a.db.get(victim, "_node").is_none());
    send(&mut a, 2, status(8));
    assert_eq!(a.db.get(victim, "_node").unwrap().seq, 2);
    assert_eq!(a.net.routes[&victim].len(), 9);
}
pub(crate) fn status_record(k: u8, seq: u64, addrs: &[SocketAddr]) -> Record {
    let list: Vec<_> = addrs.iter().map(|x| format!("\"{x}\"")).collect();
    let value = format!(
        r#"{{"addr":[{}],"version":"0","manifest":1}}"#,
        list.join(",")
    );
    signed(k, seq, "_node", value.as_bytes(), 100)
}
#[test]
fn a_status_cannot_take_another_members_address() {
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 3], 7400).into();
    // Mallory names the victim's manifest entry and an own endpoint.
    let r = status_record(3, 1, &[addr(4), addr(1), x]);
    let m = Msg::Rec(1, vec![r.raw.to_vec()]).to(&a, mallory);
    a.udp(ms(10100), addr(3), &m);
    assert!(a.db.get(mallory, "_node").is_some());
    assert_eq!(a.net.routes[&mallory], vec![addr(3), x]);
    assert_eq!(a.net.routes[&victim], vec![addr(4)]);
    // The victim roams; a later status of Mallory naming its new address
    // does not move it.
    let y: SocketAddr = ([10, 9, 9, 4], 7400).into();
    a.udp(ms(10200), y, &hello().to(&a, victim));
    assert_eq!(a.addr(victim), Some(y));
    let r = status_record(3, 2, &[y]);
    let m = Msg::Rec(2, vec![r.raw.to_vec()]).to(&a, mallory);
    a.udp(ms(10300), addr(3), &m);
    assert_eq!(a.db.get(mallory, "_node").unwrap().seq, 2);
    assert_eq!(a.addr(victim), Some(y));
    assert!(!a.diag.keys().any(|k| k.starts_with("drop")));
}
#[test]
fn a_shared_status_address_routes_each_member_by_its_own_datagrams() {
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 4], 7400).into();
    // Both statuses name x, as after a restore: neither proves anything.
    a.db.accept(status_record(4, 1, &[x]), 10).unwrap();
    a.db.accept(status_record(3, 1, &[addr(3), x]), 10).unwrap();
    a.routes();
    assert_eq!(a.net.routes[&victim], vec![x, addr(4)]);
    assert_eq!(a.net.routes[&mallory], vec![addr(3), x]);
    a.udp(ms(10100), addr(4), &hello().to(&a, victim));
    assert_eq!(a.addr(victim), Some(addr(4)));
    a.udp(ms(10200), x, &hello().to(&a, mallory));
    assert_eq!(a.addr(mallory), Some(x));
    assert_eq!(a.addr(victim), Some(addr(4)));
    // The victim takes x back by sending from it, Mallory keeps it too.
    a.udp(ms(10300), x, &hello().to(&a, victim));
    assert_eq!(a.addr(victim), Some(x));
    assert!(!a.diag.keys().any(|k| k.starts_with("drop")));
}
#[test]
fn a_replayed_or_late_datagram_does_not_move_the_route() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let peer = b.db.own;
    let early = b.seal(a.db.own, &hello()).unwrap();
    let late = b.seal(a.db.own, &hello()).unwrap();
    let new: SocketAddr = ([10, 9, 9, 9], 7400).into();
    let other: SocketAddr = ([10, 9, 9, 8], 7400).into();
    // The peer moves; one datagram is enough to reach it there.
    a.udp(ms(11000), new, &late);
    assert_eq!(a.addr(peer), Some(new));
    a.out.clear();
    a.publish(ms(11001), a.db.own, "x", b"v", &[], true, None)
        .unwrap();
    assert!(
        a.out
            .iter()
            .any(|c| matches!(c, Command::SendUdp(to, _) if *to == new))
    );
    // A delayed datagram is accepted inside the window but routes nothing.
    a.udp(ms(11002), other, &early);
    assert_eq!(a.addr(peer), Some(new));
    // A replay from another address is refused.
    a.udp(ms(11003), other, &late);
    assert_eq!(a.diag["drop.replay"], 1);
    assert_eq!(a.addr(peer), Some(new));
    // The peer also announces the new address; traffic follows it.
    b.addrs(ms(12000), vec![new]);
    pump(&mut a, &mut b, 12000);
    assert_eq!(a.net.routes[&peer][0], new);
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), b"v");
}
#[test]
fn a_forged_datagram_from_a_members_address_changes_nothing() {
    let (mut a, mallory, victim) = trio();
    let before = (replica(&a), a.net.routes.clone(), a.net.learned.clone());
    let r = signed(4, 1, "x", b"v", 100);
    let rec = Msg::Rec(1, vec![r.raw.to_vec()]);
    // Mallory's own session key under the victim's ID, from the victim's
    // address.
    let mut forged = rec.to(&a, mallory);
    forged[2..18].copy_from_slice(&victim);
    a.udp(ms(10100), addr(4), &forged);
    let x: SocketAddr = ([10, 9, 9, 9], 7400).into();
    a.udp(
        ms(10101),
        x,
        &rec.encode(victim, tag(&a, victim), 1, &[0; 32]),
    );
    assert_eq!(a.diag["drop.mac"], 2);
    assert_eq!(
        (replica(&a), a.net.routes.clone(), a.net.learned.clone()),
        before
    );
}
#[test]
fn an_address_moves_to_a_new_member() {
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 4], 7400).into();
    a.udp(ms(10100), x, &hello().to(&a, victim));
    assert_eq!(a.addr(victim), Some(x));
    // The victim went offline; the address now belongs to Mallory's host.
    a.udp(ms(10200), x, &hello().to(&a, mallory));
    assert_eq!(a.addr(mallory), Some(x));
    a.udp(ms(10300), addr(4), &hello().to(&a, victim));
    assert_eq!(a.addr(victim), Some(addr(4)));
    assert!(!a.diag.keys().any(|k| k.starts_with("drop")));
}
/// Two nodes whose manifest has no addresses; A knows B's address only as
/// a bootstrap address.
pub(crate) fn bootstrap_pair() -> (Node, Node) {
    let (a, b) = pair();
    let mut m = a.db.manifest;
    for node in &mut m.nodes {
        node.addr.clear()
    }
    let bytes = m.sign(&key(2)).unwrap();
    let start = |mut cfg: Config, bootstrap: Vec<SocketAddr>| {
        cfg.bootstrap = bootstrap;
        let mut n = Node::start(cfg, &bytes, &[], 1, ms(10000)).unwrap();
        n.reserved(ms(10000), 11024);
        n
    };
    (start(a.cfg, vec![addr(3)]), start(b.cfg, vec![]))
}
#[test]
fn first_contact_at_a_bootstrap_address() {
    let (mut a, mut b) = bootstrap_pair();
    b.out.clear();
    let out = sent(&mut a);
    let init = out.iter().find(|(to, _)| *to == addr(3)).unwrap().1.clone();
    assert_eq!((init.len(), init[1]), (HANDSHAKE, INIT));
    // B answers every copy with the same RESP, no larger, and keeps
    // nothing: no session, no route.
    for t in [10100, 10200] {
        b.udp(ms(t), addr(1), &init);
    }
    let out = sent(&mut b);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0], out[1]);
    assert_eq!(
        (out[0].0, out[0].1.len(), out[0].1[1]),
        (addr(1), HANDSHAKE, RESP)
    );
    assert!(b.net.links.is_empty() && b.net.routes[&a.db.own].is_empty());
    // The RESP names the first-contact nonce: A starts the session with B
    // there and sends CONF; a second copy is `replay`.
    a.udp(ms(10300), addr(3), &out[0].1);
    assert_eq!(a.addr(b.db.own), Some(addr(3)));
    let conf = sent(&mut a);
    assert_eq!((conf.len(), conf[0].0, conf[0].1[1]), (1, addr(3), CONF));
    a.udp(ms(10300), addr(3), &out[1].1);
    assert_eq!(a.diag["drop.replay"], 1);
    // The CONF switches B, which routes to A from then on.
    b.udp(ms(10400), addr(1), &conf[0].1);
    assert!(b.ready(a.db.own));
    assert_eq!(b.addr(a.db.own), Some(addr(1)));
    pump(&mut a, &mut b, 10500);
    assert!(a.ready(b.db.own));
    assert_eq!(tag(&a, b.db.own), tag(&b, a.db.own));
    a.publish(ms(11000), a.db.own, "x", b"bootstrap", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 11000);
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), b"bootstrap");
    assert!(b.diag.keys().all(|k| !k.starts_with("drop")));
    // With a confirmed session the bootstrap address is no longer used.
    a.tick(ms(11000 + PERIOD * 2));
    assert!(sent(&mut a).iter().all(|(_, d)| d[1] != INIT));
}
#[test]
fn a_spoofed_init_or_resp_does_not_stop_first_contact() {
    let (mut a, mut b) = bootstrap_pair();
    b.out.clear();
    let init = sent(&mut a)
        .into_iter()
        .find(|(to, _)| *to == addr(3))
        .unwrap()
        .1;
    // An attacker sends A a RESP for another nonce, and B an INIT in A's
    // name from its own address: neither changes anything.
    let s = crate::pair::shared(&key(3), &key(1).verifying_key()).unwrap();
    let k = crate::pair::key(&s, b.db.own, a.db.own);
    let forged = Msg::Resp([9; 16], [8; 16]).encode(b.db.own, [0; 4], 0, &k);
    a.udp(ms(10050), addr(3), &forged);
    assert_eq!(a.diag["drop.replay"], 1);
    let x: SocketAddr = ([10, 9, 9, 9], 7400).into();
    let spoofed = Msg::Init([5; 16]).encode(a.db.own, [0; 4], 0, &[0; 32]);
    b.udp(ms(10050), x, &spoofed);
    let reflected = sent(&mut b);
    assert_eq!(reflected.len(), 1);
    assert_eq!((reflected[0].0, reflected[0].1.len()), (x, HANDSHAKE));
    // Delivered to A, that RESP names no nonce of A: `replay`.
    a.udp(ms(10060), addr(3), &reflected[0].1);
    assert_eq!(a.diag["drop.replay"], 2);
    assert!(a.net.links.is_empty() && b.net.links.is_empty());
    b.udp(ms(10100), addr(1), &init);
    for (_, d) in sent(&mut b) {
        a.udp(ms(10100), addr(3), &d)
    }
    pump(&mut a, &mut b, 10200);
    assert!(a.ready(b.db.own) && b.ready(a.db.own));
}
#[test]
fn a_failed_address_is_marked_for_one_member_only() {
    // Two members behind one address; one stops answering there.
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 4], 7400).into();
    a.udp(ms(10100), x, &hello().to(&a, victim));
    a.udp(ms(10100), x, &hello().to(&a, mallory));
    assert_eq!((a.addr(victim), a.addr(mallory)), (Some(x), Some(x)));
    a.publish(ms(10200), a.db.own, "x", b"v", &[], true, None)
        .unwrap();
    let mut t = 10200;
    while !a.net.peers[&mallory].down {
        t += 20;
        a.tick(ms(t));
        // The victim acknowledges everything, Mallory nothing.
        let ack = Msg::Ack(vec![(1, 100)], 1024).to(&a, victim);
        a.udp(ms(t), x, &ack);
        assert!(t < 60000);
    }
    assert!(!a.net.peers[&victim].down);
    assert_eq!(a.addr(victim), Some(x));
    assert_eq!(a.addr(mallory), Some(addr(3)));
}
/// Tick `x` and deliver what it sends to `y`; the datagrams sent.
pub(crate) fn step(x: &mut Node, y: &mut Node, t: u64) -> Vec<Vec<u8>> {
    x.tick(ms(t));
    let out: Vec<_> = sent(x).into_iter().map(|(_, d)| d).collect();
    for d in &out {
        y.udp(ms(t), x.cfg.addrs[0], d)
    }
    out
}
/// Restart `n` from `snapshot` with a new seed.
pub(crate) fn restart_from(n: &Node, snapshot: &[u8], seed: u8, now: u64) -> Node {
    let cfg = Config {
        key: n.cfg.key.clone(),
        roots: n.cfg.roots.clone(),
        seed: [seed; 32],
        addrs: n.cfg.addrs.clone(),
        bootstrap: n.cfg.bootstrap.clone(),
        debug: true,
        floor: 0,
    };
    let bound = if snapshot.is_empty() { 0 } else { n.db.bound };
    let mut r = Node::start(cfg, &n.db.signed.raw, snapshot, bound, ms(now)).unwrap();
    if bound != 0 {
        let bound = r.db.reserve().unwrap();
        r.reserved(ms(now), bound);
    }
    r
}
#[test]
fn a_replayed_init_changes_nothing_in_a_live_session() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (pa, pb) = (a.db.own, b.db.own);
    let state = |n: &Node, p: Id| (tag(n, p), n.net.links[&p].switched, n.net.learned[&p]);
    let before = state(&b, pa);
    // A captured INIT of A (any INIT: it carries only a nonce), replayed
    // from anywhere: every copy gets the same RESP and nothing else.
    let init = Msg::Init([3; 16]).encode(pa, [0; 4], 0, &[0; 32]);
    let x: SocketAddr = ([10, 9, 9, 9], 7400).into();
    for t in 0..5 {
        b.udp(ms(11000 + t), x, &init);
    }
    let out = sent(&mut b);
    assert_eq!(out.len(), 5);
    assert!(
        out.iter()
            .all(|o| *o == out[0] && o.0 == x && o.1[1] == RESP)
    );
    assert_eq!(state(&b, pa), before);
    // Its RESP replayed to A, which runs no series: `replay`.
    a.udp(ms(11010), x, &out[0].1);
    assert_eq!(a.diag["drop.replay"], 1);
    assert_eq!(
        state(&a, pb),
        (before.0, a.net.links[&pb].switched, addr(3))
    );
    // The session goes on.
    both_ways(&mut a, &mut b, 12000);
    assert_eq!(state(&b, pa), before);
}
/// Datagrams captured in one session are refused in every later one:
/// after both sides restart, after a crash without a snapshot, and the
/// CONF that made a session after the responder switched again.
#[test]
fn captured_datagrams_of_an_earlier_session_are_refused() {
    let (mut a, mut b) = starting_pair();
    let (pa, pb) = (a.db.own, b.db.own);
    // Capture everything A sends B while the first session is made.
    let mut captured = vec![];
    for i in 0..20 {
        let t = 10000 + i * 20;
        captured.extend(step(&mut a, &mut b, t));
        step(&mut b, &mut a, t);
    }
    let conf = captured.iter().find(|d| d[1] == CONF).unwrap().clone();
    let data: Vec<_> = captured.iter().filter(|d| d[1] < INIT).cloned().collect();
    assert!(!data.is_empty() && b.ready(pa));
    // In the live session the window refuses them.
    let replays = b.diag.get("drop.replay").copied().unwrap_or(0);
    b.udp(ms(11000), addr(1), &conf);
    b.udp(ms(11000), addr(1), &data[0]);
    assert_eq!(b.diag["drop.replay"], replays + 2);
    // Both restart from their snapshots.
    let mut a = restart_from(&a, &a.snapshot(), 11, 12000);
    let mut b = restart_from(&b, &b.snapshot(), 12, 12000);
    pump(&mut a, &mut b, 12000);
    assert!(a.ready(pb) && b.ready(pa));
    let check = |b: &mut Node, t| {
        let before = (replica(b), b.net.learned.clone(), tag(b, pa));
        let x: SocketAddr = ([10, 9, 9, 9], 7400).into();
        b.out.clear();
        for d in data.iter().chain([&conf]) {
            b.udp(ms(t), x, d);
        }
        assert!(sent(b).is_empty());
        assert_eq!((replica(b), b.net.learned.clone(), tag(b, pa)), before);
        assert!(b.diag["drop.session"] >= data.len() as u64);
        assert!(b.diag["drop.replay"] >= 1);
    };
    check(&mut b, 13000);
    // B crashes and loses its data directory, same key: it rejoins at
    // once and still refuses them.
    let mut b = restart_from(&b, &[], 13, 14000);
    // It writes after its first complete sync: A answered its earlier run
    // within T/2, so that is the next round.
    let mut t = 14000;
    while b.lost {
        pump(&mut a, &mut b, t);
        t += 400;
        assert!(t < 14000 + PERIOD + 5000);
    }
    assert!(a.ready(pb) && b.ready(pa));
    b.reserved(ms(t), b.db.next + SEQ_BLOCK);
    both_ways(&mut a, &mut b, t);
    check(&mut b, t + 1000);
}
/// INITs that cross, with every datagram delivered in a random order: one
/// session results, the same on both sides.
#[test]
fn simultaneous_inits() {
    for seed in 0..64u64 {
        let (mut a, mut b) = pair();
        let mut pool: Vec<(bool, Vec<u8>)> = vec![];
        let mut r = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        for i in 0..100 {
            let t = 10000 + i * 20;
            a.tick(ms(t));
            b.tick(ms(t));
            pool.extend(sent(&mut a).into_iter().map(|(_, d)| (true, d)));
            pool.extend(sent(&mut b).into_iter().map(|(_, d)| (false, d)));
            let mut later = vec![];
            for (to_b, d) in std::mem::take(&mut pool) {
                r ^= r << 13;
                r ^= r >> 7;
                r ^= r << 17;
                if r % 3 == 0 {
                    later.push((to_b, d));
                } else if to_b {
                    b.udp(ms(t), addr(1), &d)
                } else {
                    a.udp(ms(t), addr(3), &d)
                }
            }
            later.reverse();
            pool = later;
        }
        assert!(a.ready(b.db.own) && b.ready(a.db.own), "seed {seed}");
        assert_eq!(tag(&a, b.db.own), tag(&b, a.db.own), "seed {seed}");
        both_ways(&mut a, &mut b, 13000);
    }
}
/// Regression: in an INIT/INIT crossing the higher ID, once confirmed by
/// the lower one's ACK, is not switched by a late copy of the lower one's
/// CONF to the session the lower one has left.
#[test]
fn a_late_crossing_conf_does_not_split_the_session() {
    let (a, b) = pair();
    let (mut lo, mut hi) = if a.db.own < b.db.own { (a, b) } else { (b, a) };
    let (l, h) = (lo.db.own, hi.db.own);
    let datagrams = |n: &mut Node, kind: u8| -> Vec<Vec<u8>> {
        sent(n)
            .into_iter()
            .map(|(_, d)| d)
            .filter(|d| d[1] == kind)
            .collect()
    };
    let (lo_at, hi_at) = (lo.cfg.addrs[0], hi.cfg.addrs[0]);
    // Both INIT at once, both answer, both take the RESP and send CONF.
    let (li, hi_init) = (datagrams(&mut lo, INIT), datagrams(&mut hi, INIT));
    hi.udp(ms(10001), lo_at, &li[0]);
    lo.udp(ms(10001), hi_at, &hi_init[0]);
    let (lr, hr) = (datagrams(&mut lo, RESP), datagrams(&mut hi, RESP));
    hi.udp(ms(10002), lo_at, &lr[0]);
    lo.udp(ms(10002), hi_at, &hr[0]);
    let (lc, hc) = (datagrams(&mut lo, CONF), datagrams(&mut hi, CONF));
    // The lower switches to the higher's session and answers with ACK,
    // which confirms the higher.
    lo.udp(ms(10003), hi_at, &hc[0]);
    let sums = datagrams(&mut lo, ACK);
    for d in &sums {
        hi.udp(ms(10004), lo_at, d);
    }
    assert!(hi.ready(l) && lo.ready(h));
    // Only now the lower's CONF arrives: `replay`, nothing changes.
    let replays = hi.diag.get("drop.replay").copied().unwrap_or(0);
    hi.udp(ms(10005), lo_at, &lc[0]);
    assert_eq!(hi.diag["drop.replay"], replays + 1);
    assert_eq!(tag(&hi, l), tag(&lo, h));
    both_ways(&mut lo, &mut hi, 11000);
}
/// A member removed and readmitted in the same run: CONFs of it captured
/// before stay `replay`.
#[test]
fn a_captured_conf_stays_refused_after_readmission() {
    let (mut a, mut b) = starting_pair();
    let mut confs = vec![];
    for i in 0..20 {
        let t = 10000 + i * 20;
        step(&mut a, &mut b, t);
        confs.extend(step(&mut b, &mut a, t).into_iter().filter(|d| d[1] == CONF));
    }
    assert!(!confs.is_empty() && a.ready(b.db.own));
    let (bytes, other) = without_b(&a, 2);
    a.load(ms(11000), &bytes).unwrap();
    a.load(ms(11001), &readmit(&a, other, 3)).unwrap();
    let replays = a.diag.get("drop.replay").copied().unwrap_or(0);
    for d in &confs {
        a.udp(ms(11002), addr(3), d);
    }
    assert_eq!(a.diag["drop.replay"], replays + confs.len() as u64);
    assert!(a.net.links[&b.db.own].session.is_none());
    pump(&mut a, &mut b, 11100);
    both_ways(&mut a, &mut b, 12000);
}
#[test]
fn a_member_roams_mid_session() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (pa, pb) = (a.db.own, b.db.own);
    let t0 = tag(&a, pb);
    let late = b.seal(pa, &hello()).unwrap();
    // B moves to y and goes on in the same session: its first datagram
    // from there moves A's route.
    let y: SocketAddr = ([10, 9, 9, 9], 7400).into();
    b.cfg.addrs = vec![y];
    b.publish(ms(11000), pb, "moved", b"1", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 11000);
    assert_eq!(a.db.get(pb, "moved").unwrap().value(), b"1");
    assert_eq!((a.addr(pb), tag(&a, pb), tag(&b, pa)), (Some(y), t0, t0));
    // A late datagram from the old address does not move it back.
    a.udp(ms(11500), addr(3), &late);
    assert_eq!(a.addr(pb), Some(y));
    a.publish(ms(11600), pa, "back", b"1", &[], true, None)
        .unwrap();
    assert!(sent(&mut a).iter().all(|(to, _)| *to == y));
    for k in ["session", "replay", "mac"] {
        assert!(!a.diag.contains_key(&format!("drop.{k}")), "{:?}", a.diag);
    }
}
#[test]
fn replies_follow_the_route_not_the_source() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let peer = b.db.own;
    let open = |n| Msg::Sync(n, 0, Op::Open(1, [0; 16], false));
    let early = b.seal(a.db.own, &open(100)).unwrap();
    let early2 = b.seal(a.db.own, &open(101)).unwrap();
    let late = b.seal(a.db.own, &hello()).unwrap();
    a.udp(ms(11000), addr(3), &late);
    a.out.clear();
    let x: SocketAddr = ([10, 9, 9, 9], 7400).into();
    // A late datagram from another address gets its ROOT...
    a.udp(ms(11001), x, &early);
    let out = sent(&mut a);
    assert!(out.iter().any(|(_, b)| b[1] == SYNC));
    assert!(out.iter().all(|(to, _)| *to == addr(3)));
    // ...and one that finds the peer down as well, both at its route.
    a.net.peers.get_mut(&peer).unwrap().down = true;
    a.udp(ms(11002), x, &early2);
    let out = sent(&mut a);
    assert!(out.iter().any(|(_, b)| b[1] == SYNC));
    assert!(out.iter().all(|(to, _)| *to == addr(3)));
    assert_eq!(a.addr(peer), Some(addr(3)));
}
#[test]
fn a_roamed_peer_is_reached_first_at_its_new_address() {
    let (mut a, _, victim) = trio();
    // The route is the learned source, then status addresses, then
    // manifest entries, without ranking.
    a.db.accept(status_record(4, 1, &[addr(5)]), 10).unwrap();
    a.routes();
    assert_eq!(a.net.routes[&victim], vec![addr(5), addr(4)]);
    let y: SocketAddr = ([10, 9, 9, 4], 7400).into();
    a.udp(ms(10100), y, &hello().to(&a, victim));
    assert_eq!(a.net.routes[&victim], vec![y, addr(5), addr(4)]);
    assert_eq!(a.addr(victim), Some(y));
    a.routes();
    assert_eq!(a.net.routes[&victim][0], y);
}
/// Exchange datagrams like `pump`, without sync frames: records arrive
/// only by push.
pub(crate) fn pump_pushes(a: &mut Node, b: &mut Node, t: u64) {
    for i in 0..20 {
        for reverse in [false, true] {
            let (x, y) = if reverse {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            x.tick(ms(t + i * 20));
            for (_, bytes) in sent(x) {
                if bytes[1] != crate::wire::SYNC {
                    y.udp(ms(t + i * 20), x.cfg.addrs[0], &bytes)
                }
            }
        }
    }
}
#[test]
fn pushes_across_a_peer_restart_all_arrive() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    for i in 0..10 {
        a.publish(ms(10500), a.db.own, &format!("a{i}"), b"1", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, 10500 + i * 400);
    }
    // A push is lost as B stops; B restarts; A's next pushes, still in the
    // old session, are dropped as `session`. The handshake B opens makes a
    // new session, in which A sends every push not acknowledged again.
    a.publish(ms(19950), a.db.own, "lost", b"1", &[], true, None)
        .unwrap();
    a.tick(ms(19950));
    sent(&mut a);
    let mut r = restart_from(&b, &b.snapshot(), 2, 20000);
    for i in 0..5 {
        a.publish(ms(20000), a.db.own, &format!("x{i}"), b"1", &[], true, None)
            .unwrap();
        a.tick(ms(20000));
        for (_, bytes) in sent(&mut a) {
            r.udp(ms(20000), addr(1), &bytes)
        }
    }
    pump_pushes(&mut a, &mut r, 20000);
    // More distinct pushes than A used IDs before the restart.
    for i in 0..40 {
        a.publish(ms(21000), a.db.own, &format!("y{i}"), b"1", &[], true, None)
            .unwrap();
        pump_pushes(&mut a, &mut r, 21000 + i * 400);
    }
    assert!(r.db.get(a.db.own, "lost").is_some(), "{:?}", r.diag);
    let paths = (0..5).map(|i| format!("x{i}"));
    for p in paths.chain((0..40).map(|i| format!("y{i}"))) {
        assert!(r.db.get(a.db.own, &p).is_some(), "{p} {:?}", r.diag);
    }
    assert!(r.diag["drop.session"] > 0);
    // More than a receive window later nothing stalls.
    flood(&mut a, &mut r, 22000);
}
#[test]
fn a_replayed_old_datagram_does_not_stall_a_readmitted_member() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    b.publish(ms(10100), b.db.own, "old", b"1", &[], true, None)
        .unwrap();
    b.tick(ms(10100));
    // A numbered datagram of B an attacker captures.
    let captured: Vec<_> = sent(&mut b)
        .into_iter()
        .map(|(_, x)| x)
        .filter(|x| x[1] == 1)
        .collect();
    for x in &captured {
        a.udp(ms(10100), addr(3), x)
    }
    pump(&mut a, &mut b, 10100);
    // B's IDs to A run past a receive window above the captured one.
    flood(&mut a, &mut b, 11000);
    let t = 11000 + (INPUT_QUEUE as u64 + 200) * 20;
    let (bytes, other) = without_b(&a, 2);
    a.load(ms(t), &bytes).unwrap();
    sent(&mut a);
    a.load(ms(t + 1), &readmit(&a, other, 3)).unwrap();
    // The replay is of a session A no longer has: `session`.
    a.udp(ms(t + 2), ([10, 9, 9, 9], 7400).into(), &captured[0]);
    assert_eq!(a.diag["drop.session"], 1);
    pump(&mut a, &mut b, t + 3);
    both_ways(&mut a, &mut b, t + 1000);
    assert!(!a.diag.contains_key("drop.window"), "{:?}", a.diag);
}
#[test]
fn no_datagram_rows_below_debug() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    a.cfg.debug = false;
    b.cfg.debug = false;
    a.publish(ms(11000), a.db.own, "x", b"v", &[], true, None)
        .unwrap();
    let mut events = vec![];
    for (i, cmd) in std::mem::take(&mut a.out).into_iter().enumerate() {
        match cmd {
            Command::SendUdp(_, bytes) => b.udp(ms(11001 + i as u64), addr(1), &bytes),
            Command::Log(row) => events.push(row["event"].clone()),
            _ => {}
        }
    }
    b.udp(ms(11100), addr(1), &[0; 64]);
    for cmd in std::mem::take(&mut b.out) {
        if let Command::Log(row) = cmd {
            events.push(row["event"].clone())
        }
    }
    assert!(b.db.get(a.db.own, "x").is_some());
    assert!(events.contains(&json!("drop")), "{events:?}");
    for e in ["send", "recv", "store"] {
        assert!(!events.contains(&json!(e)), "{e}: {events:?}");
    }
}
/// Tick both nodes every 20 ms from `from` for `span` ms, the wall clock
/// `step` seconds off; B takes and sends datagrams only when `alive`.
/// Returns A's handshake series (distinct INIT nonces) and the sequences
/// of its own status records.
pub(crate) fn stepped(
    a: &mut Node,
    b: &mut Node,
    from: u64,
    span: u64,
    step: i64,
    alive: bool,
) -> (usize, BTreeSet<u64>) {
    let (mut series, mut statuses) = (BTreeSet::new(), BTreeSet::new());
    for t in (from..from + span).step_by(20) {
        let now = wall(t, step);
        a.tick(now);
        for (_, bytes) in sent(a) {
            if bytes[1] == INIT {
                series.insert(bytes[PREFIX..PREFIX + 16].to_vec());
            }
            if alive {
                b.udp(now, a.cfg.addrs[0], &bytes)
            }
        }
        b.tick(now);
        for (_, bytes) in sent(b) {
            if alive {
                a.udp(now, b.cfg.addrs[0], &bytes)
            }
        }
        statuses.insert(a.db.get(a.db.own, "_node").unwrap().seq);
    }
    (series.len(), statuses)
}
/// Monotonic `t` ms; the wall clock two hours later plus `step` seconds.
pub(crate) fn wall(t: u64, step: i64) -> Now {
    Now {
        mono: t,
        unix: (t / 1000 + 7200).saturating_add_signed(step),
    }
}
/// D-19: the wall clock stepped back one hour, then forward one day, moves
/// no protocol timer: retries and handshake rounds keep their periods, and the
/// status, with more than half of its lifetime left, is not published
/// again. A forward step still expires records.
#[test]
fn timers_ignore_wall_clock_steps() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let mut t = 11000;
    for step in [-3600, 86400] {
        stepped(&mut a, &mut b, t, 40_000, step, true);
        t += 40_000;
        assert!(!a.net.peers[&b.db.own].down);
        if step > 0 {
            assert!(a.db.get(a.db.own, "short").is_none());
            assert!(a.db.get(a.db.own, "x").is_some());
        }
        let retx = a.diag.get("retx").copied().unwrap_or(0);
        a.publish(wall(t, step), a.db.own, "x", b"1", &[], true, None)
            .unwrap();
        a.publish(
            wall(t, step),
            a.db.own,
            "short",
            b"1",
            &[],
            true,
            Some(3600),
        )
        .unwrap();
        let (series, statuses) = stepped(&mut a, &mut b, t, 125_000, step, false);
        t += 125_000;
        assert!(a.diag["retx"] >= retx + u64::from(RETRIES), "{step}");
        assert!(a.net.peers[&b.db.own].down, "{step}");
        // The down member gets a series at once and one every minute.
        assert!(series >= 2, "{step}: {series} series");
        assert_eq!(statuses.len(), 1, "{step}: {statuses:?}");
    }
}
/// An event at `t` monotonic milliseconds with the wall clock at `unix`.
pub(crate) fn at(t: u64, unix: u64) -> Now {
    Now { mono: t, unix }
}
/// A clock below the floor signs nothing and expires nothing; once it
/// passes the floor the node writes, announces and collects again.
#[test]
fn a_clock_below_the_floor_signs_and_expires_nothing() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    a.publish(ms(11000), a.db.own, "short", b"1", &[], true, Some(5))
        .unwrap();
    let floor = 10_000_000;
    let cfg = Config {
        key: key(1),
        roots: a.cfg.roots.clone(),
        seed: [2; 32],
        addrs: a.cfg.addrs.clone(),
        bootstrap: vec![],
        debug: true,
        floor,
    };
    let mut a = Node::start(
        cfg,
        &a.db.signed.raw,
        &a.snapshot(),
        a.db.bound,
        at(12000, 100),
    )
    .unwrap();
    let bound = a.db.reserve().unwrap();
    a.reserved(at(12000, 100), bound);
    let before = a.db.next;
    let now = at(13000, 100);
    assert!(a.clock_behind(now));
    assert_eq!(
        a.publish(now, a.db.own, "x", b"1", &[], true, None),
        Err(Reason::Clock)
    );
    // GC finds "short" expired by any clock but removes nothing, and the
    // node logs the clock instead of announcing.
    a.out.clear();
    for t in (13000..13000 + 3 * GC_PERIOD).step_by(20) {
        a.tick(at(t, 100));
    }
    assert!(a.db.get(a.db.own, "short").is_some());
    assert_eq!(a.db.next, before);
    let logs: Vec<_> = (a.out.iter())
        .filter_map(|c| match c {
            Command::Log(l) if l["event"] == "clock" => Some(l.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0]["reason"], "clock");
    assert_eq!(logs[0]["level"], "error");
    // An incoming record refused as `future` raises no mark.
    let other = b.db.own;
    session(&mut a, other);
    let r = signed(3, 5000, "y", b"v", floor + APP_TTL);
    a.udp(
        at(43000, 100),
        addr(3),
        &Msg::Rec(1, vec![r.raw.to_vec()]).to(&a, other),
    );
    assert_eq!(a.diag.get("drop.future"), Some(&1), "{:?}", a.diag);
    assert!(a.db.get(other, "y").is_none());
    // The clock passes the floor.
    let t = 50000;
    a.tick(at(t, floor));
    assert!(!a.clock_behind(at(t, floor)));
    assert!(a.db.get(a.db.own, "_node").unwrap().seq >= before);
    a.publish(at(t, floor), a.db.own, "x", b"1", &[], true, None)
        .unwrap();
    a.tick(at(t + GC_PERIOD, floor));
    assert!(a.db.get(a.db.own, "short").is_none());
}
/// The wall time in the snapshot is the floor of the next start, also
/// when the clock went back in the meantime.
#[test]
fn the_floor_survives_a_restart_through_the_snapshot() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    a.tick(at(11000, 5000));
    let snapshot = a.snapshot();
    let mut r = restart_from(&a, &snapshot, 2, 12000);
    // restart_from starts at 12 s on the wall clock: below 5000 s.
    assert!(r.clock_behind(ms(12000)));
    assert_eq!(
        r.publish(ms(12000), r.db.own, "x", b"1", &[], true, None),
        Err(Reason::Clock)
    );
    // The floor stays in the next snapshot while the clock is behind.
    let again = restart_from(&r, &r.snapshot(), 3, 13000);
    assert!(again.clock_behind(at(13000, 4999)));
    r.publish(at(13000, 5000), r.db.own, "x", b"1", &[], true, None)
        .unwrap();
    // The build time is a floor too.
    let cfg = Config {
        key: key(1),
        roots: a.cfg.roots.clone(),
        seed: [5; 32],
        addrs: a.cfg.addrs.clone(),
        bootstrap: vec![],
        debug: true,
        floor: 20,
    };
    let n = Node::start(cfg, &a.db.signed.raw, &[], 1, ms(15000)).unwrap();
    assert!(n.clock_behind(ms(15000)));
    assert!(!n.clock_behind(ms(20000)));
}
/// Without its seq file a node waits for its first complete sync, then
/// continues SEQ_GAP above every own sequence a peer returned, with no
/// clone on either side.
#[test]
fn a_lost_seq_file_continues_above_the_peers() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    for i in 0..5 {
        a.publish(ms(10500), a.db.own, &format!("k{i}"), b"1", &[], true, None)
            .unwrap();
    }
    pump(&mut a, &mut b, 11000);
    let own = a.db.own;
    let high = b.db.index[&own].last_key_value().map(|(s, _)| *s).unwrap();
    assert!(high > 1000);
    // The data directory is lost: no snapshot, no seq file.
    let cfg = Config {
        key: key(1),
        roots: a.cfg.roots.clone(),
        seed: [2; 32],
        addrs: a.cfg.addrs.clone(),
        bootstrap: vec![],
        debug: true,
        floor: 0,
    };
    let mut a = Node::start(cfg, &a.db.signed.raw, &[], 0, ms(20000)).unwrap();
    assert!(!a.out.iter().any(|c| matches!(c, Command::ReserveSeq(_))));
    assert_eq!(
        a.publish(ms(20000), own, "x", b"1", &[], true, None),
        Err(Reason::Quota)
    );
    // The first complete sync brings the own records back from the peer.
    // B answered the earlier run within T/2, so the first OPEN is busy and
    // the next round succeeds.
    let mut t = 20000;
    while a.lost {
        pump(&mut a, &mut b, t);
        t += 400;
        assert!(t < 20000 + PERIOD + 5000);
        assert!(a.publish(ms(t), own, "x", b"1", &[], true, None).is_err());
    }
    assert!(a.db.get(own, "k4").is_some());
    assert_eq!(a.db.next, high + SEQ_GAP);
    assert!(a.reserving);
    let bound = a.db.reserve().unwrap();
    a.reserved(ms(t), bound);
    a.publish(ms(t), own, "x", b"1", &[], true, None).unwrap();
    pump(&mut a, &mut b, t);
    assert!(b.db.get(own, "x").unwrap().seq > high + SEQ_GAP);
    assert!(!a.diag.contains_key("clone") && !b.diag.contains_key("clone"));
    assert_eq!((a.db.clones, b.db.clones), (0, 0));
}
/// A removal that arrives in a record list stops the list: the records
/// after it are not stored.
#[test]
fn records_after_the_own_removal_are_not_taken() {
    let (mut a, mallory, _) = trio();
    let mut m = a.db.manifest.clone();
    m.nodes.remove(0);
    m.serial = 2;
    let removal = m.sign(&key(2)).unwrap();
    let after = signed(3, 5000, "after", b"v", 10 + APP_TTL);
    let list = vec![removal.clone(), after.raw.to_vec()];
    a.udp(ms(10100), addr(3), &Msg::Rec(1, list).to(&a, mallory));
    a.tick(ms(10200));
    assert!(a.excluded());
    assert!(a.db.get(mallory, "after").is_none());
    assert!((a.out.iter()).any(|c| matches!(c, Command::SaveManifest(r) if **r == *removal)));
}
/// Node 1 with members "mallory" (key 3) and "victim" (key 4).
pub(crate) fn trio() -> (Node, Id, Id) {
    let (mut n, mallory, victim) = starting_trio();
    n.out.clear();
    (n, mallory, victim)
}
/// The same node inside its startup window.
pub(crate) fn starting_trio() -> (Node, Id, Id) {
    let mut m = crate::db::tests::fixture().0.manifest;
    m.nodes[0].addr.push(addr(1));
    for (i, name) in [(3u8, "mallory"), (4u8, "victim")] {
        m.nodes.push(Member {
            name: name.into(),
            key: hex(key(i).verifying_key().as_bytes()),
            tags: vec![],
            addr: vec![addr(i)],
            accept_to: vec![],
        });
    }
    let mut n = Node::start(
        Config {
            key: key(1),
            roots: m.root_keys.clone(),
            seed: [1; 32],
            addrs: vec![addr(1)],
            bootstrap: vec![],
            debug: true,
            floor: 0,
        },
        &m.sign(&key(2)).unwrap(),
        &[],
        // A seq file of an earlier run: own sequences do not start at one.
        1000,
        ms(10000),
    )
    .unwrap();
    n.reserved(ms(10000), 11024);
    n.out.clear();
    // Both members switched the node to a session of theirs.
    for a in [m.nodes[1].id(), m.nodes[2].id()] {
        session(&mut n, a)
    }
    (n, m.nodes[1].id(), m.nodes[2].id())
}
pub(crate) fn signed(k: u8, seq: u64, path: &str, value: &[u8], expires: u64) -> Record {
    Record::sign(
        &key(k),
        seq,
        Write {
            path,
            value,
            props: &[],
            flags: 2,
            expires,
        },
    )
    .unwrap()
}

#[test]
fn late_fragments_of_a_refused_record_open_no_assembly() {
    let (a, mut b) = pair();
    let r = signed(1, 1, "x", &[7; 1000], 100);
    b.ingest(&signed(1, 2, "x", b"new", 100).raw).unwrap();
    b.data(a.db.own, &Msg::Rec(1, vec![r.raw.to_vec()]))
        .unwrap();
    assert!(!b.db.holds(&r.hash));
    b.data(
        a.db.own,
        &Msg::Frag(2, r.hash, r.raw.len() as u32, 0, vec![r.raw[0]]),
    )
    .unwrap();
    assert_eq!(b.assembly_bytes(), 0);
}

#[test]
fn late_fragments_of_a_replaced_record_open_no_assembly() {
    let (a, mut b) = pair();
    let r = signed(1, 1, "x", &[7; 1000], 100);
    let n = r.raw.len() as u32;
    b.data(a.db.own, &Msg::Frag(1, r.hash, n, 0, r.raw.to_vec()))
        .unwrap();
    assert!(b.db.holds(&r.hash));
    b.ingest(&signed(1, 2, "x", b"new", 100).raw).unwrap();
    assert!(!b.db.holds(&r.hash));
    b.data(a.db.own, &Msg::Frag(2, r.hash, n, 1, r.raw[1..].to_vec()))
        .unwrap();
    assert_eq!(b.assembly_bytes(), 0);
}

#[test]
fn a_fragment_without_a_slot_is_sent_again() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    // Grow the window so all ten fragments leave before any ACK.
    for i in 0..10 {
        let t = 11000 + i * 400;
        a.publish(ms(t), a.db.own, "warm", b"x", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, t);
    }
    a.route_mtu(ms(15000), addr(3), 700);
    a.out.clear();
    let paths = ["a", "b", "c", "d", "e"];
    for path in paths {
        a.publish(ms(15000), a.db.own, path, &[7; 1000], &[], true, None)
            .unwrap();
    }
    let fragments: Vec<_> = sent(&mut a)
        .into_iter()
        .filter(|(_, b)| b[1] == FRAG)
        .collect();
    assert_eq!(fragments.len(), 10);
    // Lose every second fragment. Four first halves occupy all slots.
    for (_, bytes) in fragments.into_iter().step_by(2) {
        b.udp(ms(15000), addr(1), &bytes);
    }
    for i in 0..5 {
        pump_pushes(&mut a, &mut b, 15001 + 400 * i);
    }
    for path in paths {
        assert_eq!(b.db.get(a.db.own, path).unwrap().value(), [7; 1000]);
    }
    assert_eq!(b.assembly_bytes(), 0);
}

#[test]
fn a_full_reassembly_budget_keeps_the_pair_up() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    for i in 0..100 {
        let m = Msg::Frag(1, [0; 16], MAX_RECORD as u32, 0, vec![1]);
        if b.net.assemblies.push([i; 16], 11000, &m).is_err() {
            break;
        }
    }
    assert!(REASSEMBLY_MAX - b.assembly_bytes() < MAX_RECORD * 9 / 8);
    let peer = a.db.own;
    let m = Msg::Frag(100, [9; 16], MAX_RECORD as u32, 0, vec![1]);
    assert_eq!(b.message(peer, m.clone()), Err(Reason::Reassembly));
    // The receiver already took the ID and acknowledges every retry.
    assert_eq!(b.message(peer, m), Ok(()));
    let p = b.net.peers.get_mut(&peer).unwrap();
    assert!(matches!(p.ack(11001,100,true),Some(Msg::Ack(ids,_)) if ids.contains(&(100,1))));
    assert!(!p.down);
}

/// Contact is lost while a record is only partly on its way, once as
/// plain fragments and once re-cut to a lower MTU, and comes back in the
/// same session after the handshake attempts ended. The rest of the record
/// was dropped, so the down catch-up sends it again (D-29).
#[test]
fn a_record_cut_off_by_down_arrives_by_push() {
    for mtu in [ROUTE, 700] {
        let (mut a, mut b) = pair();
        pump(&mut a, &mut b, 10000);
        let (own, peer) = (a.db.own, b.db.own);
        let session = tag(&a, peer);
        a.out.clear();
        a.publish(ms(11000), own, "big", &[42; 40_000], &[], true, None)
            .unwrap();
        a.route_mtu(ms(11001), addr(3), mtu);
        let mut t = 11002;
        while !a.net.peers[&peer].down || a.net.links[&peer].series.is_some() {
            a.tick(ms(t));
            a.out.clear();
            t += 20;
            assert!(t < 100_000);
        }
        b.out.clear();
        b.at(ms(t));
        b.ack_now(own);
        for (_, d) in sent(&mut b) {
            a.udp(ms(t), addr(3), &d);
        }
        assert!(!a.net.peers[&peer].down);
        for i in 0..20 {
            pump_pushes(&mut a, &mut b, t + 400 * i);
        }
        assert_eq!(tag(&a, peer), session);
        let got = b.db.get(own, "big").expect("arrived by push");
        assert_eq!(got.value(), [42; 40_000]);
        assert_eq!(b.assembly_bytes(), 0);
    }
}
/// The same with more records than the receiver assembles at once and an
/// MTU drop during the outage: the fillers take one slot, so the catch-up
/// gets through at once.
#[test]
fn many_records_cut_off_by_down_arrive_after_an_mtu_drop() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (own, peer) = (a.db.own, b.db.own);
    let session = tag(&a, peer);
    // Grow the window so fragments of every record leave.
    for i in 0..16 {
        let t = 11000 + i * 400;
        a.publish(ms(t), own, "warm", b"x", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, t);
    }
    a.out.clear();
    for i in 0..8 {
        a.publish(
            ms(18000),
            own,
            &format!("r{i}"),
            &[7; 2000],
            &[],
            true,
            None,
        )
        .unwrap();
    }
    assert_eq!(sizes(&a, addr(3), FRAG).len(), 16);
    let mut t = 18020;
    while !a.net.peers[&peer].down || a.net.links[&peer].series.is_some() {
        a.tick(ms(t));
        a.out.clear();
        t += 20;
        assert!(t < 100_000);
    }
    a.route_mtu(ms(t), addr(3), 600);
    b.out.clear();
    b.at(ms(t));
    b.ack_now(own);
    for (_, d) in sent(&mut b) {
        a.udp(ms(t), addr(3), &d);
    }
    for i in 0..5 {
        pump_pushes(&mut a, &mut b, t + 400 * i);
    }
    assert_eq!(tag(&a, peer), session);
    for i in 0..8 {
        let r = b.db.get(own, &format!("r{i}")).expect("arrived by push");
        assert_eq!(r.value(), [7; 2000]);
    }
    assert_eq!(b.assembly_bytes(), 0);
}
/// Four records in flight to `b` when `a` learns a new address of it that
/// was never probed. Returns both nodes, that address and the sizes of the
/// datagrams in flight.
fn moved_in_flight() -> (Node, Node, SocketAddr, Vec<usize>) {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    a.out.clear();
    for i in 0..4 {
        a.publish(
            ms(11000),
            a.db.own,
            &format!("r{i}"),
            &[7; 1000],
            &[],
            true,
            None,
        )
        .unwrap();
    }
    let flight = sizes(&a, addr(3), REC);
    assert_eq!(flight.len(), 4);
    a.out.clear();
    let new: SocketAddr = ([10, 9, 9, 9], 7400).into();
    a.at(ms(11001));
    a.learn(b.db.own, new);
    (a, b, new, flight)
}
/// A member moved to an address whose MTU is not known yet: the flight is
/// neither re-cut nor sent again before its retry, and a new record goes
/// at MTU_MIN. An answer as large as the old route changes nothing.
#[test]
fn a_new_address_keeps_the_flight_until_probed() {
    let (mut a, b, new, flight) = moved_in_flight();
    a.flush(b.db.own);
    assert_eq!(probes(&a, new), 1);
    assert!(sizes(&a, new, REC).is_empty() && sizes(&a, new, FRAG).is_empty());
    // Room for one more record.
    let p = a.net.peers.get_mut(&b.db.own).unwrap();
    p.acknowledged(11002, &[(p.first_in_flight(), 1)], 8);
    a.publish(ms(11002), a.db.own, "late", &[7; 1000], &[], true, None)
        .unwrap();
    let frag = sizes(&a, new, FRAG);
    assert!(!frag.is_empty() && frag.iter().all(|n| *n <= MTU_MIN));
    a.out.clear();
    a.route_mtu(ms(11003), new, ROUTE);
    assert!(sizes(&a, new, REC).is_empty());
    // The retries go whole.
    a.tick(ms(15000));
    assert_eq!(sizes(&a, new, REC), flight[1..]);
}
/// The answer for the new address re-cuts at once what does not fit it.
#[test]
fn the_answer_for_a_new_address_recuts_at_once() {
    let (mut a, mut b, new, _) = moved_in_flight();
    a.flush(b.db.own);
    a.out.clear();
    a.route_mtu(ms(11002), new, 700);
    // One-byte fillers for the four IDs.
    let frag = sizes(&a, new, FRAG);
    let least = frag.iter().min().unwrap();
    assert_eq!(frag.iter().filter(|n| *n == least).count(), 4);
    for i in 0..5 {
        for (_, d) in sent(&mut a) {
            assert!(d.len() <= 700);
            b.udp(ms(11003 + i * 400), addr(1), &d);
        }
        pump_pushes(&mut a, &mut b, 11003 + i * 400);
    }
    for i in 0..4 {
        let r = b.db.get(a.db.own, &format!("r{i}")).expect("arrived");
        assert_eq!(r.value(), [7; 1000]);
    }
}
