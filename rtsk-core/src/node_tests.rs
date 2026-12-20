use super::*;
use crate::manifest::{Member, Rule};
fn addr(i: u8) -> SocketAddr {
    ([10, 1, 1, i], 7400).into()
}
fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
}
static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
/// Datagrams a test forges with a member's key, with fresh counters.
trait Seal {
    fn to(&self, n: &Node, from: Id, epoch: u32) -> Vec<u8>;
}
impl Seal for Msg {
    fn to(&self, n: &Node, from: Id, epoch: u32) -> Vec<u8> {
        let k = (1..=20)
            .map(key)
            .find(|k| id(k.verifying_key().as_bytes()) == from)
            .unwrap();
        let s = crate::pair::shared(&k, &n.cfg.key.verifying_key()).unwrap();
        let c = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.encode(from, epoch, c, &crate::pair::key(&s, from, n.db.own))
    }
}
fn pair() -> (Node, Node) {
    let (mut a, mut b) = starting_pair();
    // Most tests start after the startup window.
    for n in [&mut a, &mut b] {
        n.start -= START_WAIT;
        n.settle();
    }
    (a, b)
}
/// Two fresh nodes inside their startup window.
fn starting_pair() -> (Node, Node) {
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
                mtu: 1200,
                epoch: 1,
                addrs: vec![addr(i)],
                bootstrap: vec![],
                prefer: vec![],
            },
            &m.sign(&key(2)).unwrap(),
            &[],
            0,
            10000,
        )
        .unwrap();
        assert!(n.db.records.is_empty());
        n.reserved(10000, 11024);
        n
    };
    (start(1), start(3))
}
fn pump(a: &mut Node, b: &mut Node, t: u64) {
    for i in 0..20 {
        for reverse in [false, true] {
            let (x, y) = if reverse {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            x.tick(t + i * 20);
            for cmd in std::mem::take(&mut x.out) {
                if let Command::SendUdp(_, bytes) = cmd {
                    y.udp(t + i * 20, x.cfg.addrs[0], &bytes)
                }
            }
        }
    }
}
#[test]
fn delivery_and_epoch() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    a.publish(11000, a.db.own, "x", &[8; 8000], &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 11000);
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), [8; 8000]);
    let sum = Msg::Sum([1; 16]);
    b.udp(12000, addr(1), &sum.encode(a.db.own, 4, 1 << 40, &[9; 32]));
    assert_eq!(b.diag["drop.mac"], 1);
    assert_eq!(b.peers[&a.db.own].epoch, Some(1));
    b.udp(12001, addr(1), &sum.to(&b, a.db.own, 4));
    assert_eq!(b.peers[&a.db.own].epoch, Some(4));
    // The previous epoch is over.
    b.udp(12002, addr(1), &sum.to(&b, a.db.own, 1));
    assert_eq!(b.diag["drop.replay"], 1);
}
/// Exchange datagrams for `ms` with a tick every 20 ms, losing about 5% of
/// them in each direction.
fn lossy(a: &mut Node, b: &mut Node, t: u64, ms: u64, mut seed: u64) {
    for i in 0..ms / 20 {
        for reverse in [false, true] {
            let (x, y) = if reverse {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            x.tick(t + i * 20);
            for (_, bytes) in sent(x) {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                if !(seed >> 33).is_multiple_of(20) {
                    y.udp(t + i * 20, x.cfg.addrs[0], &bytes)
                }
            }
        }
    }
}
fn without_b(a: &Node, serial: u64) -> (Vec<u8>, Member) {
    let mut m = a.db.manifest.clone();
    let other = m.nodes.pop().unwrap();
    m.serial = serial;
    (m.sign(&key(2)).unwrap(), other)
}
fn readmit(a: &Node, other: Member, serial: u64) -> Vec<u8> {
    let mut m = a.db.manifest.clone();
    m.nodes.push(other);
    m.serial = serial;
    m.sign(&key(2)).unwrap()
}
/// More numbered datagrams in each direction than a receive window holds:
/// a hole in either window would stall delivery as `window`.
fn flood(a: &mut Node, b: &mut Node, t: u64) {
    let n = INPUT_QUEUE as u64 + 100;
    for i in 0..n {
        let t = t + i * 20;
        for x in [&mut *a, &mut *b] {
            x.reserved(t, x.db.next + 1024)
        }
        a.publish(t, a.db.own, "flood", &i.to_be_bytes(), &[], true, None)
            .unwrap();
        b.publish(t, b.db.own, "flood", &i.to_be_bytes(), &[], true, None)
            .unwrap();
        for reverse in [false, true] {
            let (x, y) = if reverse {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            x.tick(t);
            for (_, bytes) in sent(x) {
                y.udp(t, x.cfg.addrs[0], &bytes)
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
fn both_ways(a: &mut Node, b: &mut Node, t: u64) {
    assert!(b.db.active());
    a.publish(t, a.db.own, "from-a", b"1", &[], true, None)
        .unwrap();
    b.publish(t, b.db.own, "from-b", b"2", &[], true, None)
        .unwrap();
    pump(a, b, t);
    assert_eq!(b.db.get(a.db.own, "from-a").unwrap().value(), b"1");
    assert_eq!(a.db.get(b.db.own, "from-b").unwrap().value(), b"2");
}
#[test]
fn excluded_then_return() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (bytes, other) = without_b(&a, 2);
    a.load(11000, &bytes).unwrap();
    pump(&mut a, &mut b, 11000);
    assert!(!b.db.active());
    assert!(b.db.records.is_empty());
    assert_eq!(
        b.publish(11500, b.db.own, "x", b"", &[], true, None),
        Err("member")
    );
    // The removal was acknowledged: A keeps nothing of B.
    assert!(a.leaving.is_empty() && !a.peers.contains_key(&b.db.own));
    assert!(a.keys.recv(&b.db.own).is_none());
    // B learns of another manifest while it is excluded.
    let mut m = a.db.manifest.clone();
    m.serial = 3;
    let bytes = m.sign(&key(2)).unwrap();
    a.load(11800, &bytes).unwrap();
    b.load(11800, &bytes).unwrap();
    assert!(!b.db.active());
    a.load(12000, &readmit(&a, other, 4)).unwrap();
    pump(&mut a, &mut b, 12000);
    both_ways(&mut a, &mut b, 13000);
    flood(&mut a, &mut b, 14000);
}
#[test]
fn a_removed_member_learns_its_removal_through_loss() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (bytes, _) = without_b(&a, 2);
    a.load(11000, &bytes).unwrap();
    assert!(a.leaving.contains_key(&b.db.own));
    // The first transmission is lost, then 5% of everything.
    sent(&mut a);
    lossy(&mut a, &mut b, 11000, 10000, 7);
    assert_eq!(b.db.manifest.serial, 2);
    assert!(!b.db.active());
    assert_eq!(
        b.publish(21000, b.db.own, "x", b"v", &[], true, None),
        Err("member")
    );
    assert!(a.leaving.is_empty() && !a.peers.contains_key(&b.db.own));
    assert!(a.keys.recv(&b.db.own).is_none());
    // From now on B is an unknown sender to A, without a reply.
    b.tick(21000 + SUM_PERIOD * 2);
    for (_, bytes) in sent(&mut b) {
        a.udp(21000 + SUM_PERIOD * 2, addr(3), &bytes)
    }
    assert!(a.diag["drop.member"] > 0);
    assert!(sent(&mut a).is_empty());
}
#[test]
fn a_silent_removed_member_is_forgotten_after_retries() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    // B writes enough that both sides' datagram IDs are well past one.
    for i in 0..40 {
        a.publish(10500, a.db.own, &format!("a{i}"), b"1", &[], true, None)
            .unwrap();
        b.publish(10500, b.db.own, &format!("b{i}"), b"1", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, 10500 + i * 400);
    }
    let (bytes, other) = without_b(&a, 2);
    a.load(30000, &bytes).unwrap();
    let mut to_b = 0;
    for t in (30000..50000).step_by(20) {
        a.tick(t);
        to_b += sent(&mut a).iter().filter(|(to, _)| *to == addr(3)).count();
    }
    assert_eq!(to_b, 1 + RETRIES as usize);
    assert!(a.leaving.is_empty() && !a.peers.contains_key(&b.db.own));
    assert!(a.keys.recv(&b.db.own).is_none());
    let peer = b.db.own;
    assert!(!a.windows.contains_key(&peer) && !a.restarted.contains(&peer));
    assert!(!a.renewed.contains(&peer));
    assert_eq!(b.db.manifest.serial, 1);
    // B never learned of its removal and keeps its IDs; A continues its
    // own and follows B's when B returns.
    a.load(50000, &readmit(&a, other, 3)).unwrap();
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
        a.publish(10500, a.db.own, &format!("a{i}"), b"1", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, 10500 + i * 400);
    }
    let (bytes, other) = without_b(&a, 2);
    a.load(30000, &bytes).unwrap();
    for t in (30000..50000).step_by(20) {
        a.tick(t);
        sent(&mut a);
    }
    // B was off during its removal and starts again in a new epoch.
    let cfg = Config {
        key: key(3),
        roots: b.cfg.roots.clone(),
        mtu: 1200,
        epoch: 2,
        addrs: vec![addr(3)],
        bootstrap: vec![],
        prefer: vec![],
    };
    let raw = b.db.signed.raw.clone();
    let mut b = Node::start(cfg, &raw, &b.snapshot(), 0, 50000).unwrap();
    b.reserved(50000, 60000);
    b.start -= START_WAIT;
    a.load(50000, &readmit(&a, other, 3)).unwrap();
    pump(&mut a, &mut b, 50000);
    assert_eq!(b.db.manifest.serial, 3);
    both_ways(&mut a, &mut b, 51000);
    flood(&mut a, &mut b, 52000);
}
#[test]
fn readmission_while_the_removal_is_pending() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (bytes, other) = without_b(&a, 2);
    a.load(11000, &bytes).unwrap();
    sent(&mut a);
    a.load(11001, &readmit(&a, other, 3)).unwrap();
    assert!(a.leaving.is_empty());
    pump(&mut a, &mut b, 11002);
    assert_eq!(b.db.manifest.serial, 3);
    both_ways(&mut a, &mut b, 12000);
}
#[test]
fn readmission_after_a_lossy_removal() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (bytes, other) = without_b(&a, 2);
    a.load(11000, &bytes).unwrap();
    lossy(&mut a, &mut b, 11000, 10000, 11);
    assert!(!b.db.active());
    a.load(21000, &readmit(&a, other, 3)).unwrap();
    lossy(&mut a, &mut b, 21000, 10000, 13);
    both_ways(&mut a, &mut b, 31000);
}
#[test]
fn denial_final() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    a.publish(16000, b.db.own, "x", b"before", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 16000);
    assert_eq!(b.diag["to.denied"], 1);
    let mut m = a.db.manifest.clone();
    m.nodes[1].accept_to.push(Rule {
        from: vec!["node".into()],
        paths: vec!["+".into()],
    });
    m.serial = 2;
    a.load(17000, &m.sign(&key(2)).unwrap()).unwrap();
    pump(&mut a, &mut b, 17000);
    assert!(b.db.get(b.db.own, "x").is_none());
    a.publish(18000, b.db.own, "x", b"after", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 18000);
    let r = b.db.get(b.db.own, "x").unwrap();
    assert_eq!(r.value(), b"after");
    assert_eq!(source(r.props()).unwrap().unwrap().0, a.db.own);
}
#[test]
fn pages_and_stream_ceiling() {
    let (mut a, b) = pair();
    let peer = b.db.own;
    let first = Msg::Full(0, 2, vec![(peer, 99)]).to(&a, peer, 1);
    a.udp(10100, addr(3), &first);
    let id = *a.wants.keys().next().unwrap();
    assert_eq!(a.done(peer, id, peer, 0, u64::MAX), Err("unverified"));
    assert_eq!(a.db.mark(peer), 0);
    for page in [1, 0, 1] {
        a.udp(10200, addr(3), &Msg::Full(page, 2, vec![]).to(&a, peer, 1))
    }
    assert!(a.offers[&peer].is_empty())
}
#[test]
fn snapshot_with_old_root_set_uses_newer_authenticated_file() {
    let (a, b) = pair();
    let snap = a.snapshot();
    let mut cfg = a.cfg;
    let mut m = a.db.manifest;
    let root = key(5);
    m.root_keys.push(hex(root.verifying_key().as_bytes()));
    m.serial += 1;
    cfg.roots = m.root_keys.clone();
    let disk = m.sign(&root).unwrap();
    let mut n = Node::start(cfg, &disk, &snap, 11024, 20000).unwrap();
    assert_eq!(n.db.manifest.serial, 2);
    assert_eq!(n.db.next, 11024);
    n.reserved(20000, 12048);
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
        let mut n = Node::start(cfg, &bytes, &[], 0, 10000).unwrap();
        n.reserved(10000, 11024);
        n
    };
    let mut a = start(a.cfg);
    let mut b = start(b.cfg);
    pump(&mut a, &mut b, 10000);
    a.publish(11000, a.db.own, "x", b"bootstrap", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 11000);
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), b"bootstrap");
}
#[test]
fn restart_during_p4_wait_does_not_lose_or_repeat_requests() {
    let (mut a, mut b) = starting_pair();
    let mut m = a.db.manifest.clone();
    m.serial += 1;
    m.nodes[1].accept_to.push(Rule {
        from: vec!["*".into()],
        paths: vec!["act/#".into()],
    });
    let signed = m.sign(&key(2)).unwrap();
    a.load(11000, &signed).unwrap();
    b.load(11000, &signed).unwrap();
    a.publish(12000, b.db.own, "act/open", b"one", &[], true, None)
        .unwrap();
    // Deliver the signed request while the recovery exchange is still pending.
    let request =
        a.db.get(a.db.own, &format!("_to/{}/act/open", hex(&b.db.own)))
            .unwrap();
    b.ingest(a.db.own, 0, &request.raw).unwrap();
    assert_eq!(b.pending.len(), 1);
    assert!(b.db.get(b.db.own, "act/open").is_none());
    let restart = |b: Node, t| {
        let data = b.snapshot();
        let bound = b.db.bound;
        let mut next = Node::start(b.cfg, &signed, &data, bound, t).unwrap();
        next.reserved(t, bound + SEQ_BLOCK);
        next.tick(t + START_WAIT);
        next
    };
    let b = restart(b, 13000);
    let result = b.db.get(b.db.own, "act/open").unwrap().clone();
    assert_eq!(result.value(), b"one");
    let b = restart(b, 20000);
    assert_eq!(b.db.get(b.db.own, "act/open").unwrap().hash, result.hash)
}
#[test]
fn diagnostic_events() {
    let (mut a, b) = pair();
    a.udp(12000, addr(3), &[2]);
    let sum = Msg::Sum([0; 16]);
    a.udp(12001, addr(3), &sum.encode(b.db.own, 1, 1, &[0; 32]));
    a.udp(12002, addr(7), &sum.encode([7; 16], 1, 1, &[0; 32]));
    let replayed = sum.to(&a, b.db.own, 1);
    a.udp(12003, addr(3), &replayed);
    a.udp(12003, addr(3), &replayed);
    assert_eq!(a.load(12003, &[]), Err("format"));
    for reason in ["version", "mac", "member", "replay", "format"] {
        assert_eq!(a.status(12003)["diag"][format!("drop.{reason}")], 1);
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
    a.load(12000, &first).unwrap();
    b.load(12000, &other).unwrap();
    let _ = a.load(12001, &other);
    let _ = b.load(12001, &first);
    assert_eq!(a.db.signed.raw, b.db.signed.raw);
    assert_eq!(a.db.signed.hash, hash(&first).min(hash(&other)));
}

#[test]
fn short_replacement_becomes_a_signed_tombstone() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    a.publish(11000, a.db.own, "x", b"old", &[], true, Some(864000))
        .unwrap();
    a.publish(12000, a.db.own, "x", b"new", &[], true, Some(1))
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

fn sent(n: &mut Node) -> Vec<(SocketAddr, Vec<u8>)> {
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
    // D-15: neither a datagram nor a HELLO of an unknown ID is answered.
    let (mut a, _) = pair();
    a.out.clear();
    let outsider = Msg::Sum([1; 16]).encode([4; 16], 42, 1, &[0; 32]);
    let hello = Msg::Hello.encode([4; 16], 42, 0, &[0; 32]);
    for t in [11000, 11000 + HELLO_REPLY] {
        a.udp(t, addr(8), &outsider);
        a.udp(t, addr(8), &hello);
    }
    assert!(sent(&mut a).is_empty());
    assert_eq!(a.diag["drop.member"], 4);
    assert!(a.replies.is_empty());
}
proptest::proptest! {
#[test]
fn forged_datagrams_preserve_the_replica(kind in 1u8..=8, epoch in proptest::prelude::any::<u32>(), body in proptest::collection::vec(proptest::prelude::any::<u8>(),0..1200)){
    let(mut a,b)=pair();
    let before=a.snapshot();
    let mut packet=Msg::Sum([0;16]).encode(b.db.own,epoch,1,&[0;32]);
    packet[1]=kind;
    packet.truncate(PREFIX);
    packet.extend(body);
    a.udp(11000,addr(99),&packet);
    proptest::prop_assert_eq!(a.snapshot(),before);
}
}

proptest::proptest! {
    #[test]
    fn repair_recovers_random_overwrites_after_reordering_and_loss(
        timeline in proptest::collection::vec((0u8..8,proptest::prelude::any::<u8>(),proptest::prelude::any::<bool>()),1..32)
    ){
        let (mut a,mut b)=pair();
        let mut delivered=vec![];
        for (i,(topic,order,arrived)) in timeline.into_iter().enumerate(){
            let path=format!("value/{topic}");
            a.publish(11000,a.db.own,&path,&[i as u8],&[],true,None).unwrap();
            if arrived {delivered.push((order,a.db.get(a.db.own,&path).unwrap().clone()))}
        }
        // Model loss before a fresh peer epoch. No direct retransmission
        // survives, so the missing status and values must arrive via WANT.
        a.peers.clear();
        a.out.clear();
        a.cfg.epoch+=1;
        delivered.sort_by_key(|(order,_)|*order);
        for (_,record) in delivered{let _=b.db.accept(record,11);}
        b.summaries();
        pump(&mut a,&mut b,12000);
        proptest::prop_assert_eq!(a.db.mark(a.db.own),b.db.mark(a.db.own));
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
    let before = (a.db.next, a.db.mark(a.db.own));
    assert_eq!(
        a.publish(11000, a.db.own, "x", b"now", &[], false, Some(0)),
        Err("expired")
    );
    assert_eq!((a.db.next, a.db.mark(a.db.own)), before);
    a.publish(11000, a.db.own, "x", b"next", &[], false, None)
        .unwrap();
    a.publish(11000, a.db.own, "x", b"", &[], true, Some(0))
        .unwrap();
    assert_eq!(a.db.get(a.db.own, "x").unwrap().flags, 3);
}

fn p4_pair() -> (Node, Node) {
    let (mut a, mut b) = pair();
    let mut m = a.db.manifest.clone();
    m.serial += 1;
    m.nodes[1].accept_to.push(Rule {
        from: vec!["*".into()],
        paths: vec!["+".into()],
    });
    let signed = m.sign(&key(2)).unwrap();
    a.load(11000, &signed).unwrap();
    b.load(11000, &signed).unwrap();
    pump(&mut a, &mut b, 16000);
    (a, b)
}

#[test]
fn remote_properties_include_source_overhead() {
    let (mut a, mut b) = p4_pair();
    for len in [998usize, 997] {
        let mut props = vec![4];
        props.extend(((len - 3) as u16).to_be_bytes());
        props.resize(len, 1);
        a.publish(17000, a.db.own, "x", b"x", &props, false, None)
            .unwrap();
        let result = a.publish(17000, b.db.own, "y", b"y", &props, false, None);
        assert_eq!(result, if len == 997 { Ok(()) } else { Err("props") });
    }
    pump(&mut a, &mut b, 17000);
    assert_eq!(b.db.get(b.db.own, "y").unwrap().props().len(), PROPS_MAX);
}

#[test]
fn p4_quota_denial_survives_free_space_and_restart() {
    let (mut a, mut b) = p4_pair();
    for i in 0..QUOTA_TOPICS {
        b.publish(17000, b.db.own, &i.to_string(), b"x", &[], true, Some(2))
            .unwrap();
    }
    a.publish(17000, b.db.own, "act", b"on", &[], false, None)
        .unwrap();
    let req =
        a.db.get(a.db.own, &format!("_to/{}/act", hex(&b.db.own)))
            .unwrap();
    b.ingest(a.db.own, 0, &req.raw).unwrap();
    assert_eq!(b.diag["to.denied"], 1);
    b.db.gc(20);
    let snap = b.snapshot();
    let bound = b.db.bound;
    let mut restarted = Node::start(b.cfg, &b.db.signed.raw, &snap, bound, 21000).unwrap();
    restarted.reserved(21000, bound + SEQ_BLOCK);
    restarted.tick(21000 + START_WAIT);
    assert!(restarted.db.get(restarted.db.own, "act").is_none());
}

#[test]
fn gc_retires_p4_decisions_only_after_watermark_covers_replays() {
    let (mut a, mut b) = p4_pair();
    a.publish(17000, a.db.own, "gap", b"x", &[], false, None)
        .unwrap();
    a.publish(17000, b.db.own, "act", b"on", &[], false, None)
        .unwrap();
    let req =
        a.db.get(a.db.own, &format!("_to/{}/act", hex(&b.db.own)))
            .unwrap();
    b.ingest(a.db.own, 0, &req.raw).unwrap();
    b.db.remove(&(a.db.own, req.path.clone()));
    b.db.gc(18);
    assert_eq!(b.db.applied.len(), 1);
    b.db.advance(a.db.own, req.seq);
    b.db.gc(19);
    assert!(b.db.applied.is_empty());
    let before = b.db.next;
    assert_eq!(b.ingest(a.db.own, 0, &req.raw), Err("stale"));
    assert_eq!(b.db.next, before);
}

#[test]
fn p4_backpressure_defers_new_paths_without_evicting_decisions() {
    let (mut a, mut b) = p4_pair();
    for i in 0..2 * QUOTA_TOPICS {
        b.db.applied.insert((a.db.own, i.to_string()), 1);
    }
    a.publish(17000, b.db.own, "act", b"on", &[], false, None)
        .unwrap();
    let req =
        a.db.get(a.db.own, &format!("_to/{}/act", hex(&b.db.own)))
            .unwrap();
    b.ingest(a.db.own, 0, &req.raw).unwrap();
    assert_eq!(b.db.applied.len(), 2 * QUOTA_TOPICS);
    assert!(b.db.get(b.db.own, "act").is_none());
    b.db.gc(18);
    b.tick(18000);
    assert_eq!(b.db.get(b.db.own, "act").unwrap().value(), b"on");
}

#[test]
fn restart_recovers_own_records_held_above_a_peer_mark() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10_000);
    let own = a.db.own;
    let snapshot = a.snapshot();
    // A prior incarnation was isolated when it announced itself. Its next
    // publication reached B, but B could not advance past the missing link.
    a.announce();
    a.publish(11_000, own, "survives", b"sent", &[], true, None)
        .unwrap();
    let survives = a.db.get(own, "survives").unwrap().clone();
    b.db.accept(survives.clone(), 11).unwrap();
    assert!(b.db.mark(own) < survives.seq);
    let mut cfg = a.cfg;
    cfg.epoch += 1;
    let mut a = Node::start(cfg, &a.db.signed.raw, &snapshot, 12_000, 12_000).unwrap();
    a.reserved(12_000, 13_024);
    pump(&mut a, &mut b, 12_000);
    // The startup WANT carries records above the peer's mark, and the
    // window closes once the only peer has answered (D-12).
    assert_eq!(
        a.db.get(own, "survives").map(|r| r.value()),
        Some(b"sent".as_slice())
    );
    assert!(a.settled);
    b.summaries();
    pump(&mut a, &mut b, 13_000);
    assert_eq!(a.db.mark(own), b.db.mark(own));
}
#[test]
fn a_startup_done_does_not_raise_the_own_mark() {
    let (mut a, mallory, _) = starting_trio();
    let own = a.db.own;
    a.tick(10_001);
    let w0 = a.db.mark(own);
    let id = *a
        .wants
        .iter()
        .find(|(_, w)| w.peer == mallory)
        .expect("startup WANT to mallory")
        .0;
    let top = a.verified(own);
    assert!(top > w0);
    a.udp(
        10_100,
        addr(3),
        &Msg::Done(1, id, own, w0, top).to(&a, mallory, 1),
    );
    assert_eq!(a.db.mark(own), w0);
    assert!(!a.settled);
    a.tick(10_000 + START_WAIT);
    assert!(a.settled);
    assert_eq!(a.db.mark(own), top);
}
#[test]
fn a_failed_startup_want_is_not_repeated() {
    let (mut a, mallory, _) = starting_trio();
    let own = a.db.own;
    a.tick(10_001);
    let id = *a.wants.iter().find(|(_, w)| w.peer == mallory).unwrap().0;
    let from = a.wants[&id].from;
    a.udp(
        10_100,
        addr(3),
        &Msg::Done(1, id, own, from, u64::MAX - 1).to(&a, mallory, 1),
    );
    assert_eq!(a.diag["drop.unverified"], 1);
    for t in [10_200, 10_300] {
        a.tick(t);
    }
    assert!(!a.wants.values().any(|w| w.peer == mallory));
}
#[test]
fn a_bad_record_cannot_end_another_peers_stream() {
    let (mut a, mallory, victim) = starting_trio();
    a.tick(10_001);
    let id = *a.wants.iter().find(|(_, w)| w.peer == victim).unwrap().0;
    a.udp(
        10_100,
        addr(3),
        &Msg::Rec(1, id, vec![vec![0; 114]]).to(&a, mallory, 1),
    );
    assert!(a.diag.keys().any(|k| k.starts_with("drop.")));
    assert_eq!(a.wants.get(&id).map(|w| w.peer), Some(victim));
}
#[test]
fn an_own_want_from_the_top_is_ignored() {
    let (mut a, mallory, _) = trio();
    a.udp(
        10_100,
        addr(3),
        &Msg::Want(1, mallory, u64::MAX).to(&a, mallory, 1),
    );
    a.tick(10_200);
    assert!(!a.out.iter().any(|c| matches!(c, Command::SendUdp(_, b)
        if b[1] == 7)));
}
#[test]
fn startup_writes_do_not_chain_until_the_window_closes() {
    let (mut a, _) = starting_pair();
    let own = a.db.own;
    let mark = a.db.mark(own);
    a.publish(11_000, own, "x", b"v", &[], true, None).unwrap();
    let r = a.db.get(own, "x").unwrap().clone();
    assert_eq!(r.prev, r.seq - 1);
    assert_eq!(a.db.mark(own), mark);
    // The silent peer never answers the startup WANT: the window closes on
    // time and the own mark covers the own records.
    a.tick(10_000 + START_WAIT - 1);
    assert!(!a.settled);
    a.tick(10_000 + START_WAIT);
    assert!(a.settled);
    assert_eq!(a.db.mark(own), r.seq);
    a.publish(16_000, own, "y", b"v", &[], true, None).unwrap();
    assert_eq!(a.db.get(own, "y").unwrap().prev, r.seq);
    assert_eq!(a.db.mark(own), r.seq + 1);
}
/// Node 1 with members "mallory" (key 3) and "victim" (key 4).
fn trio() -> (Node, Id, Id) {
    let (mut n, mallory, victim) = starting_trio();
    n.start -= START_WAIT;
    n.settle();
    // Each member has been heard once from its manifest address: with no
    // saved state the first datagram does not route, later ones do.
    for (a, i) in [(mallory, 3), (victim, 4)] {
        n.udp(10000, addr(i), &Msg::Sum(n.digest()).to(&n, a, 1));
    }
    assert!(n.learned.is_empty() && !n.diag.keys().any(|k| k.starts_with("drop")));
    n.out.clear();
    (n, mallory, victim)
}
/// The same node inside its startup window.
fn starting_trio() -> (Node, Id, Id) {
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
            mtu: 1200,
            epoch: 1,
            addrs: vec![addr(1)],
            bootstrap: vec![],
            prefer: vec![],
        },
        &m.sign(&key(2)).unwrap(),
        &[],
        0,
        10000,
    )
    .unwrap();
    n.reserved(10000, 11024);
    n.out.clear();
    (n, m.nodes[1].id(), m.nodes[2].id())
}
fn signed(k: u8, seq: u64, prev: u64, path: &str, value: &[u8], expires: u64) -> Record {
    Record::sign(
        &key(k),
        seq,
        prev,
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
fn done_cannot_raise_a_mark_without_signed_records() {
    let (mut a, mallory, victim) = trio();
    let huge = 1u64 << 60;
    a.udp(
        10100,
        addr(3),
        &Msg::Full(0, 1, vec![(victim, huge)]).to(&a, mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    a.udp(
        10200,
        addr(3),
        &Msg::Done(1, id, victim, 0, huge).to(&a, mallory, 1),
    );
    assert_eq!(a.db.mark(victim), 0);
    assert_eq!(a.diag["drop.unverified"], 1);
    let path = format!("_to/{}/cmd", hex(&a.db.own));
    let r = signed(4, 5, 0, &path, b"on", 100);
    a.udp(
        10500,
        addr(4),
        &Msg::Rec(1, 0, vec![r.raw.to_vec()]).to(&a, victim, 1),
    );
    assert!(a.db.get(victim, &path).is_some());
}
#[test]
fn a_stream_never_deletes_records() {
    let (mut a, mallory, victim) = trio();
    for (seq, path) in [(1, "x"), (2, "y")] {
        let r = signed(4, seq, seq - 1, path, b"v", 100);
        a.udp(
            10000 + seq,
            addr(4),
            &Msg::Rec(seq as u32, 0, vec![r.raw.to_vec()]).to(&a, victim, 1),
        );
    }
    assert_eq!(a.db.mark(victim), 2);
    assert!(a.status_of(victim).is_none());
    a.udp(
        10100,
        addr(3),
        &Msg::Full(0, 1, vec![(victim, 4)]).to(&a, mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    assert_eq!(a.wants[&id].from, 2);
    a.udp(
        10200,
        addr(3),
        &Msg::Done(1, id, victim, 2, 2).to(&a, mallory, 1),
    );
    assert!(!a.wants.contains_key(&id));
    assert!(!a.diag.keys().any(|k| k.starts_with("drop")));
    assert!(a.db.get(victim, "x").is_some());
    assert!(a.db.get(victim, "y").is_some());
}
#[test]
fn done_cannot_raise_a_root_mark_past_the_manifest() {
    let (mut a, mallory, victim) = trio();
    let root = a.db.signed.author;
    a.udp(
        10100,
        addr(3),
        &Msg::Full(0, 1, vec![(root, 1 << 60)]).to(&a, mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    let from = a.wants[&id].from;
    a.udp(
        10200,
        addr(3),
        &Msg::Done(1, id, root, from, 1 << 60).to(&a, mallory, 1),
    );
    assert_eq!(a.db.mark(root), 1);
    a.udp(
        10300,
        addr(4),
        &Msg::Full(0, 1, vec![(root, 2)]).to(&a, victim, 1),
    );
    assert!(
        a.wants
            .values()
            .any(|w| w.author == root && w.peer == victim)
    );
}
#[test]
fn done_over_superseded_records_reaches_the_streamed_sequence() {
    let (mut a, mallory, victim) = trio();
    a.udp(
        10100,
        addr(3),
        &Msg::Full(0, 1, vec![(victim, 3)]).to(&a, mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    let r = signed(4, 3, 2, "x", b"v", 100);
    a.udp(
        10200,
        addr(3),
        &Msg::Rec(1, id, vec![r.raw.to_vec()]).to(&a, mallory, 1),
    );
    a.udp(
        10300,
        addr(3),
        &Msg::Done(2, id, victim, 0, 3).to(&a, mallory, 1),
    );
    assert_eq!(a.db.mark(victim), 3);
}
#[test]
fn an_expired_streamed_record_raises_the_done_bound() {
    let (mut a, mallory, victim) = trio();
    a.udp(
        10100,
        addr(3),
        &Msg::Full(0, 1, vec![(victim, 4)]).to(&a, mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    let r = signed(4, 4, 3, "x", b"v", 5);
    a.udp(
        10200,
        addr(3),
        &Msg::Rec(1, id, vec![r.raw.to_vec()]).to(&a, mallory, 1),
    );
    assert!(a.db.get(victim, "x").is_none());
    a.udp(
        10300,
        addr(3),
        &Msg::Done(2, id, victim, 0, 4).to(&a, mallory, 1),
    );
    assert_eq!(a.db.mark(victim), 4);
}
#[test]
fn refused_offers_do_not_starve_other_authors() {
    let mut m = crate::db::tests::fixture().0.manifest;
    m.nodes[0].addr.push(addr(1));
    for i in 3..=8u8 {
        m.nodes.push(Member {
            name: format!("n{i}"),
            key: hex(key(i).verifying_key().as_bytes()),
            tags: vec![],
            addr: vec![addr(i)],
            accept_to: vec![],
        });
    }
    let mut a = Node::start(
        Config {
            key: key(1),
            roots: m.root_keys.clone(),
            mtu: 1200,
            epoch: 1,
            addrs: vec![addr(1)],
            bootstrap: vec![],
            prefer: vec![],
        },
        &m.sign(&key(2)).unwrap(),
        &[],
        0,
        10000,
    )
    .unwrap();
    a.reserved(10000, 11024);
    a.start -= START_WAIT;
    a.settle();
    let peer = m.nodes[1].id();
    let mut authors: Vec<_> = m.nodes[2..]
        .iter()
        .map(|n| (n.id(), n.key.clone()))
        .collect();
    authors.sort();
    // The four lowest authors offer marks that no signed record supports.
    let good = authors[4].0;
    let k = (3..=8u8)
        .find(|i| hex(key(*i).verifying_key().as_bytes()) == authors[4].1)
        .unwrap();
    let offer: Vec<_> = authors[..5].iter().map(|(id, _)| (*id, 7)).collect();
    let full = |a: &Node, t| a_full(a, t, peer, &offer);
    let mut n = 1;
    for round in 0..3 {
        a.udp(10100 + round * 1000, addr(3), &full(&a, round));
        let stuck: Vec<_> = a
            .wants
            .iter()
            .filter(|(_, w)| w.author != good)
            .map(|(id, w)| (*id, w.author))
            .collect();
        for (id, author) in stuck {
            a.udp(
                10200 + round * 1000,
                addr(3),
                &Msg::Done(n, id, author, 0, 7).to(&a, peer, 1),
            );
            n += 1;
        }
        if a.wants.values().any(|w| w.author == good) {
            break;
        }
    }
    let id = *a
        .wants
        .iter()
        .find(|(_, w)| w.author == good)
        .expect("the repairable author gets a stream")
        .0;
    let r = signed(k, 7, 6, "x", b"v", 100);
    a.udp(
        13000,
        addr(3),
        &Msg::Rec(n, id, vec![r.raw.to_vec()]).to(&a, peer, 1),
    );
    a.udp(
        13001,
        addr(3),
        &Msg::Done(n + 1, id, good, 0, 7).to(&a, peer, 1),
    );
    assert_eq!(a.db.mark(good), 7);
}
fn a_full(a: &Node, _round: u64, peer: Id, offer: &[(Id, u64)]) -> Vec<u8> {
    Msg::Full(0, 1, offer.to_vec()).to(a, peer, 1)
}
#[test]
fn want_prefers_a_measured_peer() {
    // Both peers offer the same mark of the author "mallory". The peer
    // "victim" has never been measured, so the measured author answers.
    let (mut a, measured, fresh) = trio();
    a.udp(10000, addr(3), &Msg::Sum([0; 16]).to(&a, measured, 1));
    a.peers.get_mut(&measured).unwrap().srtt = 500;
    a.udp(10100, addr(4), &Msg::Sum([0; 16]).to(&a, fresh, 1));
    a.offers.entry(fresh).or_default().insert(measured, 3);
    a.udp(
        10200,
        addr(3),
        &Msg::Full(0, 1, vec![(measured, 3)]).to(&a, measured, 1),
    );
    let w = a.wants.values().find(|w| w.author == measured).unwrap();
    assert_eq!(w.peer, measured);
}
#[test]
fn an_unanswered_want_moves_to_another_peer() {
    let (mut a, measured, other) = trio();
    // Both peers offer the mark of "other"; "measured" wins and stays silent.
    a.udp(10000, addr(3), &Msg::Sum([0; 16]).to(&a, measured, 1));
    a.peers.get_mut(&measured).unwrap().srtt = 5;
    a.udp(10000, addr(4), &Msg::Sum([0; 16]).to(&a, other, 1));
    a.peers.get_mut(&other).unwrap().srtt = 50;
    let offer = vec![(other, 3)];
    a.udp(
        10100,
        addr(3),
        &Msg::Full(0, 1, offer.clone()).to(&a, measured, 1),
    );
    let w = a.wants.values().find(|w| w.author == other).unwrap();
    assert_eq!(w.peer, measured);
    a.udp(
        10200,
        addr(4),
        &Msg::Full(0, 1, vec![(other, 3)]).to(&a, other, 1),
    );
    a.tick(10100 + WANT_TIMEOUT);
    a.udp(
        10200 + WANT_TIMEOUT,
        addr(3),
        &Msg::Full(0, 1, offer).to(&a, measured, 1),
    );
    let w = a.wants.values().find(|w| w.author == other).unwrap();
    assert_eq!(w.peer, other);
}
#[test]
fn own_status_fits_its_limits() {
    let mut m = crate::db::tests::fixture().0.manifest;
    m.nodes[0].addr.push(addr(1));
    let mut n = Node::start(
        Config {
            key: key(1),
            roots: m.root_keys.clone(),
            mtu: 1200,
            epoch: 1,
            addrs: (1..=12).map(addr).collect(),
            bootstrap: vec![],
            prefer: vec!["10.1.1.12/32".into()],
        },
        &m.sign(&key(2)).unwrap(),
        &[],
        0,
        10000,
    )
    .unwrap();
    n.reserved(10000, 11024);
    let s = n.status_of(n.db.own).unwrap();
    assert_eq!(s.addr.len(), NODE_ADDRS);
    assert_eq!(s.addr[0], addr(12));
}
#[test]
fn own_status_drops_counters_to_fit() {
    let (mut a, _, _) = trio();
    for i in 0..400 {
        a.diag.insert(format!("drop.reason{i:04}"), u64::MAX);
    }
    a.tick(10000 + NODE_PERIOD);
    let r = a.db.get(a.db.own, "_node").unwrap();
    assert!(r.value().len() <= NODE_MAX);
    assert!(a.status(10000).to_string().len() > NODE_MAX);
}
#[test]
fn a_peer_gets_at_most_its_mtu() {
    let (mut a, mut b) = pair();
    assert_eq!(a.mtu(b.db.own), MTU_MIN);
    b.cfg.mtu = 700;
    b.announce();
    pump(&mut a, &mut b, 10000);
    assert_eq!(a.mtu(b.db.own), 700);
    assert_eq!(b.mtu(a.db.own), 700);
    a.publish(11000, a.db.own, "x", &[7; 1000], &[], true, None)
        .unwrap();
    let mut largest = 0;
    for i in 0..20 {
        let t = 11000 + i * 20;
        a.tick(t);
        for cmd in std::mem::take(&mut a.out) {
            if let Command::SendUdp(_, bytes) = cmd {
                largest = largest.max(bytes.len());
                b.udp(t, a.cfg.addrs[0], &bytes)
            }
        }
        b.tick(t);
        for cmd in std::mem::take(&mut b.out) {
            if let Command::SendUdp(_, bytes) = cmd {
                a.udp(t, b.cfg.addrs[0], &bytes)
            }
        }
    }
    assert!(largest > MTU_MIN && largest <= 700, "{largest}");
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), [7; 1000]);
}
#[test]
fn a_restarted_peer_gets_the_minimum_until_its_new_status() {
    let (mut a, mut b) = pair();
    b.cfg.mtu = 700;
    b.announce();
    pump(&mut a, &mut b, 10000);
    assert_eq!(a.mtu(b.db.own), 700);
    // B comes back with a new epoch; its next status may name a lower MTU.
    b.cfg.epoch += 1;
    b.peers.clear();
    let sum = b.seal(a.db.own, &Msg::Sum(b.digest())).unwrap();
    a.udp(11000, b.cfg.addrs[0], &sum);
    assert_eq!(a.mtu(b.db.own), MTU_MIN);
    b.cfg.mtu = 600;
    b.announce();
    pump(&mut a, &mut b, 11000);
    assert_eq!(a.mtu(b.db.own), 600);
}
#[test]
fn a_restored_node_forgets_peer_mtus_until_new_statuses() {
    let (mut a, mut b) = pair();
    b.cfg.mtu = 700;
    b.announce();
    pump(&mut a, &mut b, 10000);
    assert_eq!(a.mtu(b.db.own), 700);
    let snapshot = a.snapshot();
    let mut cfg = a.cfg;
    cfg.epoch += 1;
    let mut a = Node::start(cfg, &a.db.signed.raw, &snapshot, 12_000, 12_000).unwrap();
    a.reserved(12_000, 13_024);
    assert_eq!(a.mtu(b.db.own), MTU_MIN);
    a.publish(12_000, a.db.own, "x", &[7; 1000], &[], true, None)
        .unwrap();
    a.tick(12_000);
    assert!(a.out.iter().all(|c| match c {
        Command::SendUdp(_, bytes) => bytes.len() <= MTU_MIN,
        _ => true,
    }));
    let sum = b.seal(a.db.own, &Msg::Sum(b.digest())).unwrap();
    a.udp(12_000, b.cfg.addrs[0], &sum);
    assert_eq!(a.mtu(b.db.own), MTU_MIN);
    b.announce();
    pump(&mut a, &mut b, 12_000);
    assert_eq!(a.mtu(b.db.own), 700);
}
#[test]
fn summary_pages_follow_the_peer_mtu() {
    let (mut a, mut b) = pair();
    for i in 0..40u8 {
        a.db.marks.insert([i + 100; 16], 1);
    }
    let size = |a: &mut Node, b: &mut Node| {
        a.out.clear();
        let sum = b.seal(a.db.own, &Msg::Sum([0; 16])).unwrap();
        a.udp(12000, b.cfg.addrs[0], &sum);
        a.out
            .iter()
            .filter_map(|c| match c {
                Command::SendUdp(_, bytes) if bytes[1] == 5 => Some(bytes.len()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let pages = size(&mut a, &mut b);
    assert!(pages.len() > 1 && pages.iter().all(|n| *n <= MTU_MIN));
    b.announce();
    pump(&mut a, &mut b, 13000);
    let pages = size(&mut a, &mut b);
    assert_eq!(pages.len(), 1);
    assert!(pages[0] > MTU_MIN && pages[0] <= 1200);
}
#[test]
fn a_datagram_above_the_own_mtu_is_accepted() {
    let (mut a, _, victim) = trio();
    a.cfg.mtu = MTU_MIN;
    let r = signed(4, 1, 0, "big", &[1; 900], 100);
    let packet = Msg::Rec(1, 0, vec![r.raw.to_vec()]).to(&a, victim, 1);
    assert!(packet.len() > MTU_MIN);
    a.udp(10100, addr(4), &packet);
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
    a.addrs(11000, addrs.clone());
    let r = a.db.get(a.db.own, "_node").unwrap().clone();
    let s: crate::db::Status = serde_json::from_slice(r.value()).unwrap();
    assert_eq!(s.addr, addrs);
    assert_eq!(s.mtu, 1200);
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
        format!(r#"{{"addr":[{}],"at":10}}"#, addr.join(","))
    };
    let send = |a: &mut Node, seq, value: String| {
        let r = signed(4, seq, seq - 1, "_node", value.as_bytes(), 100);
        let m = Msg::Rec(seq as u32, 0, vec![r.raw.to_vec()]).to(a, victim, 1);
        a.udp(10100 + seq, from, &m);
    };
    send(&mut a, 1, status(9));
    assert_eq!(a.diag["drop.format"], 1);
    assert!(a.db.get(victim, "_node").is_none());
    send(&mut a, 2, status(8));
    assert_eq!(a.db.get(victim, "_node").unwrap().seq, 2);
    assert_eq!(a.routes[&victim].len(), 9);
}
fn status_record(k: u8, seq: u64, addrs: &[SocketAddr]) -> Record {
    let list: Vec<_> = addrs.iter().map(|x| format!("\"{x}\"")).collect();
    let value = format!(r#"{{"addr":[{}],"at":10}}"#, list.join(","));
    signed(k, seq, seq - 1, "_node", value.as_bytes(), 100)
}
#[test]
fn a_status_cannot_take_another_members_address() {
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 3], 7400).into();
    // Mallory names the victim's manifest entry and an own endpoint.
    let r = status_record(3, 1, &[addr(4), addr(1), x]);
    let m = Msg::Rec(1, 0, vec![r.raw.to_vec()]).to(&a, mallory, 1);
    a.udp(10100, addr(3), &m);
    assert!(a.db.get(mallory, "_node").is_some());
    assert_eq!(a.routes[&mallory], vec![addr(3), x]);
    assert_eq!(a.routes[&victim], vec![addr(4)]);
    // The victim roams; a later status of Mallory naming its new address
    // does not move it.
    let y: SocketAddr = ([10, 9, 9, 4], 7400).into();
    a.udp(10200, y, &Msg::Sum(a.digest()).to(&a, victim, 1));
    assert_eq!(a.addr(victim), Some(y));
    let r = status_record(3, 2, &[y]);
    let m = Msg::Rec(2, 0, vec![r.raw.to_vec()]).to(&a, mallory, 1);
    a.udp(10300, addr(3), &m);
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
    assert_eq!(a.routes[&victim], vec![x, addr(4)]);
    assert_eq!(a.routes[&mallory], vec![addr(3), x]);
    a.udp(10100, addr(4), &Msg::Sum(a.digest()).to(&a, victim, 1));
    assert_eq!(a.addr(victim), Some(addr(4)));
    a.udp(10200, x, &Msg::Sum(a.digest()).to(&a, mallory, 1));
    assert_eq!(a.addr(mallory), Some(x));
    assert_eq!(a.addr(victim), Some(addr(4)));
    // The victim takes x back by sending from it, Mallory keeps it too.
    a.udp(10300, x, &Msg::Sum(a.digest()).to(&a, victim, 1));
    assert_eq!(a.addr(victim), Some(x));
    assert!(!a.diag.keys().any(|k| k.starts_with("drop")));
}
#[test]
fn a_replayed_or_late_datagram_does_not_move_the_route() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let peer = b.db.own;
    let early = b.seal(a.db.own, &Msg::Sum(a.digest())).unwrap();
    let late = b.seal(a.db.own, &Msg::Sum(a.digest())).unwrap();
    let new: SocketAddr = ([10, 9, 9, 9], 7400).into();
    let other: SocketAddr = ([10, 9, 9, 8], 7400).into();
    // The peer moves; one datagram is enough to reach it there.
    a.udp(11000, new, &late);
    assert_eq!(a.addr(peer), Some(new));
    a.out.clear();
    a.publish(11001, a.db.own, "x", b"v", &[], true, None)
        .unwrap();
    assert!(
        a.out
            .iter()
            .any(|c| matches!(c, Command::SendUdp(to, _) if *to == new))
    );
    // A delayed datagram is accepted inside the window but routes nothing.
    a.udp(11002, other, &early);
    assert_eq!(a.addr(peer), Some(new));
    // A replay from another address is refused.
    a.udp(11003, other, &late);
    assert_eq!(a.diag["drop.replay"], 1);
    assert_eq!(a.addr(peer), Some(new));
    // The peer also announces the new address; traffic follows it.
    b.addrs(12000, vec![new]);
    pump(&mut a, &mut b, 12000);
    assert_eq!(a.routes[&peer][0], new);
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), b"v");
}
#[test]
fn a_forged_datagram_from_a_members_address_changes_nothing() {
    let (mut a, mallory, victim) = trio();
    let before = (a.snapshot(), a.routes.clone());
    let r = signed(4, 1, 0, "x", b"v", 100);
    let rec = Msg::Rec(1, 0, vec![r.raw.to_vec()]);
    // Mallory's own pair key under the victim's ID, from the victim's address.
    let mut forged = rec.to(&a, mallory, 1);
    forged[2..18].copy_from_slice(&victim);
    a.udp(10100, addr(4), &forged);
    let x: SocketAddr = ([10, 9, 9, 9], 7400).into();
    a.udp(10101, x, &rec.encode(victim, 1, 1, &[0; 32]));
    assert_eq!(a.diag["drop.mac"], 2);
    assert_eq!((a.snapshot(), a.routes.clone()), before);
    assert!(!a.learned.contains_key(&victim));
}
#[test]
fn an_address_moves_to_a_new_member() {
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 4], 7400).into();
    a.udp(10100, x, &Msg::Sum(a.digest()).to(&a, victim, 1));
    assert_eq!(a.addr(victim), Some(x));
    // The victim went offline; the address now belongs to Mallory's host.
    a.udp(10200, x, &Msg::Sum(a.digest()).to(&a, mallory, 1));
    assert_eq!(a.addr(mallory), Some(x));
    a.udp(10300, addr(4), &Msg::Sum(a.digest()).to(&a, victim, 1));
    assert_eq!(a.addr(victim), Some(addr(4)));
    assert!(!a.diag.keys().any(|k| k.starts_with("drop")));
}
#[test]
fn a_hello_carrying_a_manifest_is_refused() {
    // D-16: a newer root-signed manifest in the former HELLO fragment
    // format changes nothing and allocates nothing.
    let (mut a, _, _) = trio();
    let mut m = a.db.manifest.clone();
    m.serial += 1;
    let bytes = m.sign(&key(2)).unwrap();
    let before = a.snapshot();
    for (i, chunk) in bytes.chunks(300).enumerate() {
        let mut b = Msg::Hello.encode([9; 16], 1, 0, &[0; 32]);
        b.extend(hash(&bytes));
        b.extend((bytes.len() as u32).to_be_bytes());
        b.extend(((i * 300) as u32).to_be_bytes());
        b.extend(chunk);
        a.udp(11000, addr(99), &b);
    }
    assert_eq!(a.diag["drop.format"], bytes.len().div_ceil(300) as u64);
    assert_eq!(a.db.manifest.serial, 1);
    assert_eq!(a.snapshot(), before);
    assert_eq!(a.assembly_bytes(), 0);
    assert!(sent(&mut a).is_empty());
}
#[test]
fn bootstrap_first_contact_is_a_hello_answered_by_sum() {
    let (a, b) = pair();
    let mut m = a.db.manifest;
    for node in &mut m.nodes {
        node.addr.clear()
    }
    let bytes = m.sign(&key(2)).unwrap();
    let start = |mut cfg: Config, bootstrap: Vec<SocketAddr>| {
        cfg.bootstrap = bootstrap;
        let mut n = Node::start(cfg, &bytes, &[], 0, 10000).unwrap();
        n.reserved(10000, 11024);
        n
    };
    let mut a = start(a.cfg, vec![addr(3)]);
    let mut b = start(b.cfg, vec![]);
    b.out.clear();
    let out = sent(&mut a);
    let hello = out.iter().find(|(to, _)| *to == addr(3)).unwrap().1.clone();
    assert_eq!(hello.len(), PREFIX);
    assert_eq!(hello[1], 8);
    for t in [10100, 10200] {
        b.udp(t, addr(1), &hello);
    }
    // B answers once with an empty HELLO: nothing sealed goes to an
    // address that only an unauthenticated datagram named.
    let out = sent(&mut b);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].0, &out[0].1), (addr(1), &hello_of(&b)));
    assert!(b.routes[&a.db.own].is_empty());
    // A probes its bootstrap address with two authenticated SUMs: B has
    // no saved state of A and routes only from the second.
    a.udp(10300, addr(3), &out[0].1);
    assert_eq!(a.addr(b.db.own), Some(addr(3)));
    let out = sent(&mut a);
    assert_eq!(out.len(), 2);
    for (i, (to, bytes)) in out.iter().enumerate() {
        assert_eq!((*to, bytes[1]), (addr(3), 4));
        b.udp(10400, addr(1), bytes);
        let routed = (i == 1).then_some(addr(1));
        assert_eq!(b.addr(a.db.own), routed);
    }
    // From then on A routes to B by B's authenticated datagrams.
    a.tick(10500);
    pump(&mut a, &mut b, 10500);
    assert_eq!(a.routes[&b.db.own], vec![addr(3)]);
    assert!(b.diag.keys().all(|k| !k.starts_with("drop")));
}
fn hello_of(n: &Node) -> Vec<u8> {
    Msg::Hello.encode(n.db.own, n.cfg.epoch, 0, &[0; 32])
}
#[test]
fn a_hello_reply_cannot_be_relayed_to_move_a_route() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let x: SocketAddr = ([10, 9, 9, 9], 7400).into();
    // An attacker at x claims to be B and relays whatever A answers to B.
    a.out.clear();
    a.udp(11000, x, &hello_of(&b));
    let out = sent(&mut a);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].1[1], 8);
    b.udp(11001, x, &out[0].1);
    assert_eq!(b.addr(a.db.own), Some(addr(1)));
    assert_eq!(a.addr(b.db.own), Some(addr(3)));
}
#[test]
fn a_failed_address_is_marked_for_one_member_only() {
    // Two members behind one address; one stops answering there.
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 4], 7400).into();
    a.udp(10100, x, &Msg::Sum(a.digest()).to(&a, victim, 1));
    a.udp(10100, x, &Msg::Sum(a.digest()).to(&a, mallory, 1));
    assert_eq!((a.addr(victim), a.addr(mallory)), (Some(x), Some(x)));
    a.publish(10200, a.db.own, "x", b"v", &[], true, None)
        .unwrap();
    let mut t = 10200;
    while !a.peers[&mallory].down {
        t += 20;
        a.tick(t);
        // The victim acknowledges everything, Mallory nothing.
        let ack = Msg::Ack(vec![(1, 100)], 1024).to(&a, victim, 1);
        a.udp(t, x, &ack);
        assert!(t < 60000);
    }
    assert!(!a.peers[&victim].down);
    assert_eq!(a.addr(victim), Some(x));
    assert_eq!(a.addr(mallory), Some(addr(3)));
}
/// Restart `n` from `snapshot` with a new own epoch.
fn restart_from(n: &Node, snapshot: &[u8], epoch: u32, now: u64) -> Node {
    let cfg = Config {
        key: n.cfg.key.clone(),
        roots: n.cfg.roots.clone(),
        mtu: n.cfg.mtu,
        epoch,
        addrs: n.cfg.addrs.clone(),
        bootstrap: n.cfg.bootstrap.clone(),
        prefer: n.cfg.prefer.clone(),
    };
    let mut r = Node::start(cfg, &n.db.signed.raw, snapshot, n.db.bound, now).unwrap();
    let bound = r.db.reserve().unwrap();
    r.reserved(now, bound);
    r
}
#[test]
fn a_restored_node_keeps_peer_epochs() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let peer = a.db.own;
    assert_eq!(b.db.epochs[&peer].0, 1);
    let sum = Msg::Sum([1; 16]);
    // Datagrams an attacker captures before the restart.
    let old = sum.to(&b, peer, 4);
    let seen = sum.to(&b, peer, 4);
    b.udp(11000, addr(1), &old);
    b.udp(11001, addr(1), &seen);
    assert_eq!(b.db.epochs[&peer].0, 4);
    let mut r = restart_from(&b, &b.snapshot(), 2, 12000);
    assert_eq!(r.db.epochs, b.db.epochs);
    // A lower epoch and the datagrams the snapshot covers are replays (D-17).
    r.udp(12001, addr(9), &sum.to(&r, peer, 3));
    r.udp(12001, addr(9), &old);
    r.udp(12001, addr(9), &seen);
    assert_eq!(r.diag["drop.replay"], 3);
    assert_eq!(r.learned.get(&peer), None);
    // The first datagram above them may predate the last snapshot of a
    // crash: it is processed but does not move the route.
    r.udp(12002, addr(9), &sum.to(&r, peer, 4));
    assert_eq!(r.diag["drop.replay"], 3);
    assert_eq!(r.learned.get(&peer), None);
    assert_ne!(r.addr(peer), Some(addr(9)));
    // A counter above one seen in this run does.
    r.udp(12003, addr(8), &sum.to(&r, peer, 4));
    assert_eq!(r.learned.get(&peer), Some(&addr(8)));
    // A newer epoch routes at once, and is what the next snapshot keeps.
    let mut r = restart_from(&b, &b.snapshot(), 3, 13000);
    r.udp(13001, addr(7), &sum.to(&r, peer, 5));
    assert_eq!(r.learned.get(&peer), Some(&addr(7)));
    assert_eq!(r.db.epochs[&peer].0, 5);
    let again = restart_from(&r, &r.snapshot(), 4, 14000);
    assert_eq!(again.db.epochs[&peer], r.db.epochs[&peer]);
}
#[test]
fn a_spoofed_hello_does_not_stop_first_contact() {
    // A knows B only as its bootstrap address; a third member has none.
    let (a, b) = pair();
    let mut m = a.db.manifest.clone();
    m.nodes.push(Member {
        name: "third".into(),
        key: hex(key(4).verifying_key().as_bytes()),
        tags: vec![],
        addr: vec![],
        accept_to: vec![],
    });
    for node in &mut m.nodes {
        node.addr.clear()
    }
    let bytes = m.sign(&key(2)).unwrap();
    let start = |mut cfg: Config, bootstrap: Vec<SocketAddr>| {
        cfg.bootstrap = bootstrap;
        let mut n = Node::start(cfg, &bytes, &[], 0, 10000).unwrap();
        n.reserved(10000, 11024);
        n.out.clear();
        n
    };
    let mut a = start(a.cfg, vec![addr(3)]);
    let mut b = start(b.cfg, vec![]);
    // An attacker sends A a HELLO in the third member's name from B's
    // address: A probes B's address for the wrong member, B drops it.
    let third = m.nodes[2].id();
    a.udp(10100, addr(3), &Msg::Hello.encode(third, 1, 0, &[0; 32]));
    assert_eq!(a.addr(third), Some(addr(3)));
    for (to, bytes) in sent(&mut a) {
        assert_eq!(to, addr(3));
        b.udp(10100, addr(1), &bytes);
    }
    assert_eq!(b.diag["drop.mac"], 2);
    // The hint does not stop A greeting B's address: the next SUM round
    // does, and first contact follows.
    let t = 10000 + SUM_PERIOD * 4 / 3;
    a.tick(t);
    let out = sent(&mut a);
    let hello = out.iter().find(|(to, b)| *to == addr(3) && b[1] == 8);
    b.udp(t, addr(1), &hello.unwrap().1);
    pump(&mut a, &mut b, t);
    a.publish(t + 1000, a.db.own, "x", b"v", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, t + 1000);
    assert_eq!(b.db.get(a.db.own, "x").unwrap().value(), b"v");
    assert_eq!(a.addr(b.db.own), Some(addr(3)));
    // The unanswered hint expires.
    a.tick(10100 + ADDR_RETRY);
    assert_eq!(a.addr(third), None);
}
#[test]
fn a_captured_datagram_does_not_route_without_saved_state() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let peer = a.db.own;
    // Datagrams of A an attacker captured; then B lost its data directory.
    let old: Vec<_> = (0..2)
        .map(|_| a.seal(b.db.own, &Msg::Sum([1; 16])).unwrap())
        .collect();
    let mut r = restart_from(&b, &[], 2, 12000);
    assert!(r.db.epochs.is_empty());
    r.out.clear();
    let x: SocketAddr = ([10, 9, 9, 9], 7400).into();
    // The first is processed but does not route; the SUMFULL it asks for
    // goes to A's route, not to the source.
    r.udp(12001, x, &old[0]);
    assert_eq!(r.learned.get(&peer), None);
    let out = sent(&mut r);
    assert!(out.iter().any(|(_, b)| b[1] == 5));
    assert!(out.iter().all(|(to, _)| *to == addr(1)));
    // A second one in rising order routes (the documented limit) until
    // A's next datagram.
    r.udp(12002, x, &old[1]);
    assert_eq!(r.addr(peer), Some(x));
    let next = a.seal(b.db.own, &Msg::Sum(r.digest())).unwrap();
    r.udp(12003, addr(1), &next);
    assert_eq!(r.addr(peer), Some(addr(1)));
}
#[test]
fn an_excluded_node_keeps_peer_epochs() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (bytes, _) = without_b(&a, 2);
    a.load(11000, &bytes).unwrap();
    pump(&mut a, &mut b, 11000);
    assert!(!b.db.active());
    assert_eq!(b.db.epochs[&a.db.own].0, 1);
    let r = restart_from(&b, &b.snapshot(), 2, 12000);
    assert_eq!(r.db.epochs, b.db.epochs);
}
#[test]
fn replies_follow_the_route_not_the_source() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let peer = b.db.own;
    let early = b.seal(a.db.own, &Msg::Sum([1; 16])).unwrap();
    let early2 = b.seal(a.db.own, &Msg::Sum(a.digest())).unwrap();
    let late = b.seal(a.db.own, &Msg::Sum(a.digest())).unwrap();
    a.udp(11000, addr(3), &late);
    a.out.clear();
    let x: SocketAddr = ([10, 9, 9, 9], 7400).into();
    // A late datagram from another address asks for SUMFULL...
    a.udp(11001, x, &early);
    let out = sent(&mut a);
    assert!(out.iter().any(|(_, b)| b[1] == 5));
    assert!(out.iter().all(|(to, _)| *to == addr(3)));
    // ...and one that finds the peer down gets SUM, both at its route.
    a.peers.get_mut(&peer).unwrap().down = true;
    a.udp(11002, x, &early2);
    let out = sent(&mut a);
    assert!(out.iter().any(|(_, b)| b[1] == 4));
    assert!(out.iter().all(|(to, _)| *to == addr(3)));
    assert_eq!(a.addr(peer), Some(addr(3)));
}
#[test]
fn spoofed_hellos_cannot_block_hello_replies() {
    let (mut a, b) = pair();
    a.out.clear();
    let hello = hello_of(&b);
    let n = INPUT_QUEUE as u32 + 10;
    for i in 0..n {
        let x: SocketAddr = (std::net::Ipv4Addr::from(0x0a63_0000 + i), 7400).into();
        a.udp(11000 + u64::from(i), x, &hello);
    }
    assert_eq!(a.replies.len(), INPUT_QUEUE);
    assert_eq!(sent(&mut a).len(), n as usize);
    a.udp(12000, addr(3), &hello);
    assert_eq!(sent(&mut a), vec![(addr(3), hello_of(&a))]);
    // The address just answered is not answered again.
    a.udp(12001, addr(3), &hello);
    assert!(sent(&mut a).is_empty());
}
#[test]
fn a_removed_member_that_restarts_during_its_removal_is_told() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    // Both sides' datagram IDs are past a fresh receive window.
    flood(&mut a, &mut b, 10000);
    let t = 40000;
    let (bytes, _) = without_b(&a, 2);
    a.load(t, &bytes).unwrap();
    sent(&mut a);
    // B restarts in a new epoch before the removal reaches it.
    let mut b = restart_from(&b, &b.snapshot(), 2, t);
    for k in 0..20 {
        pump(&mut a, &mut b, t + k * 400);
    }
    assert_eq!(b.db.manifest.serial, 2);
    assert!(!b.db.active());
    assert!(a.leaving.is_empty() && !a.peers.contains_key(&b.db.own));
    assert!(!b.diag.contains_key("drop.window"), "{:?}", b.diag);
}
#[test]
fn a_removed_member_cannot_keep_its_removal_open() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let peer = b.db.own;
    let (bytes, _) = without_b(&a, 2);
    a.load(11000, &bytes).unwrap();
    // B never acknowledges and claims a new epoch twice a second.
    let mut epoch = 10;
    for t in (11000..60000).step_by(20) {
        a.tick(t);
        sent(&mut a);
        if t % 500 == 0 && a.keys.recv(&peer).is_some() {
            epoch += 1;
            a.udp(t, addr(3), &Msg::Sum([1; 16]).to(&a, peer, epoch));
        }
    }
    assert!(a.leaving.is_empty() && !a.peers.contains_key(&peer));
    assert!(a.keys.recv(&peer).is_none());
    assert!(!a.windows.contains_key(&peer) && !a.restarted.contains(&peer));
    assert!(!a.renewed.contains(&peer));
}
#[test]
fn readmission_clears_an_epoch_ahead_of_the_clock() {
    let (mut a, mut b) = pair();
    // B ran once with its clock far ahead.
    b.cfg.epoch = 1 << 30;
    pump(&mut a, &mut b, 10000);
    let peer = b.db.own;
    assert_eq!(a.db.epochs[&peer].0, 1 << 30);
    // It lost its data directory and starts with the right clock: A
    // refuses it as a replay.
    let mut r = restart_from(&b, &[], 5, 11000);
    pump(&mut a, &mut r, 11000);
    assert!(a.diag["drop.replay"] > 0);
    // The operator removes and readmits it.
    let (bytes, other) = without_b(&a, 2);
    a.load(12000, &bytes).unwrap();
    a.load(12001, &readmit(&a, other, 3)).unwrap();
    assert!(!a.db.epochs.contains_key(&peer) && !a.windows.contains_key(&peer));
    pump(&mut a, &mut r, 12002);
    assert_eq!(r.db.manifest.serial, 3);
    assert_eq!(a.db.epochs[&peer].0, 5);
    // R is no longer refused.
    let replays = a.diag["drop.replay"];
    pump(&mut a, &mut r, 13000);
    assert_eq!(a.diag["drop.replay"], replays);
}
#[test]
fn a_roamed_peer_is_reached_first_at_its_new_address() {
    let (mut a, _, victim) = trio();
    // Its status and manifest entry are in the preferred range, its new
    // address is not.
    a.cfg.prefer = vec!["10.1.1.0/24".into()];
    a.db.accept(status_record(4, 1, &[addr(5)]), 10).unwrap();
    a.routes();
    assert_eq!(a.routes[&victim], vec![addr(5), addr(4)]);
    let y: SocketAddr = ([10, 9, 9, 4], 7400).into();
    a.udp(10100, y, &Msg::Sum(a.digest()).to(&a, victim, 1));
    assert_eq!(a.routes[&victim], vec![y, addr(5), addr(4)]);
    assert_eq!(a.addr(victim), Some(y));
    a.routes();
    assert_eq!(a.routes[&victim][0], y);
}
/// Exchange datagrams like `pump`, without anti-entropy (SUM, SUMFULL,
/// WANT): records arrive only by push.
fn pump_pushes(a: &mut Node, b: &mut Node, t: u64) {
    for i in 0..20 {
        for reverse in [false, true] {
            let (x, y) = if reverse {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            x.tick(t + i * 20);
            for (_, bytes) in sent(x) {
                if !matches!(bytes[1], 4..=6) {
                    y.udp(t + i * 20, x.cfg.addrs[0], &bytes)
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
        a.publish(10500, a.db.own, &format!("a{i}"), b"1", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, 10500 + i * 400);
    }
    // A push is lost as B stops; B restarts; A's next pushes, with the IDs
    // it used so far, reach it before A sees the new epoch (D-18) and
    // before the lost one is sent again.
    a.publish(19950, a.db.own, "lost", b"1", &[], true, None)
        .unwrap();
    a.tick(19950);
    sent(&mut a);
    let mut r = restart_from(&b, &b.snapshot(), 2, 20000);
    for i in 0..5 {
        a.publish(20000, a.db.own, &format!("x{i}"), b"1", &[], true, None)
            .unwrap();
        a.tick(20000);
        for (_, bytes) in sent(&mut a) {
            r.udp(20000, addr(1), &bytes)
        }
    }
    pump_pushes(&mut a, &mut r, 20000);
    // More distinct pushes than A used IDs before the restart.
    for i in 0..40 {
        a.publish(21000, a.db.own, &format!("y{i}"), b"1", &[], true, None)
            .unwrap();
        pump_pushes(&mut a, &mut r, 21000 + i * 400);
    }
    assert!(r.db.get(a.db.own, "lost").is_some(), "{:?}", r.diag);
    let paths = (0..5).map(|i| format!("x{i}"));
    for p in paths.chain((0..40).map(|i| format!("y{i}"))) {
        assert!(r.db.get(a.db.own, &p).is_some(), "{p} {:?}", r.diag);
    }
    // A keeps numbering where it was; a full window later nothing stalls.
    flood(&mut a, &mut r, 22000);
}
#[test]
fn a_replayed_old_datagram_does_not_stall_a_readmitted_member() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    b.publish(10100, b.db.own, "old", b"1", &[], true, None)
        .unwrap();
    b.tick(10100);
    // A numbered datagram of B an attacker captures.
    let captured: Vec<_> = sent(&mut b)
        .into_iter()
        .map(|(_, x)| x)
        .filter(|x| x[1] == 1)
        .collect();
    for x in &captured {
        a.udp(10100, addr(3), x)
    }
    pump(&mut a, &mut b, 10100);
    // B's IDs to A run past a receive window above the captured one.
    flood(&mut a, &mut b, 11000);
    let t = 11000 + (INPUT_QUEUE as u64 + 200) * 20;
    let (bytes, other) = without_b(&a, 2);
    a.load(t, &bytes).unwrap();
    sent(&mut a);
    a.load(t + 1, &readmit(&a, other, 3)).unwrap();
    // The replay is processed and acknowledged but sets no receive state.
    a.udp(t + 2, ([10, 9, 9, 9], 7400).into(), &captured[0]);
    pump(&mut a, &mut b, t + 3);
    both_ways(&mut a, &mut b, t + 1000);
    assert!(!a.diag.contains_key("drop.window"), "{:?}", a.diag);
}
#[test]
fn stream_datagrams_of_an_earlier_run_match_no_new_stream() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let pa = a.db.own;
    b.want(pa, pa, 0);
    let old = *b.wants.keys().last().unwrap();
    let mut r = restart_from(&b, &b.snapshot(), 2, 12000);
    r.wants.clear();
    r.want(pa, pa, 0);
    let new = *r.wants.keys().last().unwrap();
    assert!(new > 2 << 16 && new != old);
    // A sends the old stream's datagrams again after the restart: they
    // neither end nor cancel the new stream.
    let rec = Msg::Rec(500, old, vec![a.db.signed.raw.to_vec()]);
    let done = Msg::Done(501, old, pa, 0, 0);
    for m in [rec, done] {
        let x = a.seal(r.db.own, &m).unwrap();
        r.udp(12001, addr(1), &x);
    }
    assert!(r.wants.contains_key(&new));
}
#[test]
fn a_removed_member_restarting_late_in_its_retries_is_told() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (bytes, _) = without_b(&a, 2);
    a.load(11000, &bytes).unwrap();
    // B is off until A has nearly used up its retries.
    let mut to_b = 0;
    let mut t = 11000;
    while to_b < RETRIES as usize {
        a.tick(t);
        to_b += sent(&mut a).iter().filter(|(to, _)| *to == addr(3)).count();
        t += 20;
    }
    let mut r = restart_from(&b, &b.snapshot(), 2, t);
    // Its first datagrams are lost; the new epoch then gets fresh retries.
    r.tick(t);
    let x = sent(&mut r);
    a.udp(t, addr(3), &x.last().unwrap().1);
    sent(&mut a);
    for k in 0..30 {
        a.tick(t + k * 100);
        sent(&mut a);
    }
    assert!(a.leaving.contains_key(&r.db.own));
    for k in 0..20 {
        pump(&mut a, &mut r, t + 3000 + k * 400);
    }
    assert_eq!(r.db.manifest.serial, 2);
    assert!(a.leaving.is_empty());
}
