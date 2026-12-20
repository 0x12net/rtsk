use super::*;
use crate::manifest::{Member, Rule};
fn addr(i: u8) -> SocketAddr {
    ([10, 1, 1, i], 7400).into()
}
fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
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
    let sum = Msg::Sum([1; 16]).encode(a.db.own, 4);
    b.udp(12000, addr(3), &sum);
    assert_eq!(b.diag["drop.addr"], 1);
    b.udp(12001, addr(1), &sum);
    assert_eq!(b.peers[&a.db.own].epoch, Some(4));
}
#[test]
fn excluded_then_return() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let mut m = a.db.manifest.clone();
    let other = m.nodes.pop().unwrap();
    m.serial = 2;
    a.load(11000, &m.sign(&key(2)).unwrap()).unwrap();
    pump(&mut a, &mut b, 11000);
    assert!(!b.db.active());
    assert!(b.db.records.is_empty());
    assert_eq!(
        b.publish(11500, b.db.own, "x", b"", &[], true, None),
        Err("member")
    );
    m.nodes.push(other);
    m.serial = 3;
    a.load(12000, &m.sign(&key(2)).unwrap()).unwrap();
    pump(&mut a, &mut b, 12000);
    assert!(b.db.active())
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
    let first = Msg::Full(0, 2, vec![(peer, 99)]).encode(peer, 1);
    a.udp(10100, addr(3), &first);
    let id = *a.wants.keys().next().unwrap();
    assert_eq!(a.done(peer, id, peer, 0, u64::MAX), Err("unverified"));
    assert_eq!(a.db.mark(peer), 0);
    for page in [1, 0, 1] {
        a.udp(10200, addr(3), &Msg::Full(page, 2, vec![]).encode(peer, 1))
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
    b.ingest(a.db.own, 1, 0, &request.raw).unwrap();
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
    a.udp(12001, addr(1), &Msg::Sum([0; 16]).encode(b.db.own, 1));
    a.udp(12002, addr(7), &Msg::Sum([0; 16]).encode([7; 16], 1));
    assert_eq!(a.load(12003, &[]), Err("format"));
    for reason in ["version", "addr", "member", "format"] {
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

#[test]
fn outsider_reply_is_rate_limited_and_carries_only_the_manifest() {
    let (mut a, _) = pair();
    a.out.clear();
    let outsider = Msg::Sum([1; 16]).encode([4; 16], 42);
    for t in [11000, 11001, 11000 + MANIFEST_REPLY] {
        a.udp(t, addr(8), &outsider)
    }
    let packets = a
        .out
        .iter()
        .filter_map(|cmd| {
            if let Command::SendUdp(_, b) = cmd {
                Some(b)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(packets.len(), 2);
    for b in packets {
        let (_, _, m) = Msg::parse(b, 1200).unwrap();
        assert_eq!(m, Msg::Rec(0, 0, vec![a.db.signed.raw.to_vec()]));
    }
}

proptest::proptest! {
#[test]
fn unrecognized_endpoints_preserve_the_replica(kind in 1u8..=7, epoch in proptest::prelude::any::<u32>(), body in proptest::collection::vec(proptest::prelude::any::<u8>(),0..1200)){
    let(mut a,b)=pair();
    let before=a.snapshot();
    let mut packet=Msg::Sum([0;16]).encode(b.db.own,epoch);
    packet[1]=kind;
    packet.truncate(HEADER);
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
    b.ingest(a.db.own, 1, 0, &req.raw).unwrap();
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
    b.ingest(a.db.own, 1, 0, &req.raw).unwrap();
    b.db.remove(&(a.db.own, req.path.clone()));
    b.db.gc(18);
    assert_eq!(b.db.applied.len(), 1);
    b.db.advance(a.db.own, req.seq);
    b.db.gc(19);
    assert!(b.db.applied.is_empty());
    let before = b.db.next;
    assert_eq!(b.ingest(a.db.own, 1, 0, &req.raw), Err("stale"));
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
    b.ingest(a.db.own, 1, 0, &req.raw).unwrap();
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
        &Msg::Done(1, id, own, w0, top).encode(mallory, 1),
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
        &Msg::Done(1, id, own, from, u64::MAX - 1).encode(mallory, 1),
    );
    assert_eq!(a.diag["drop.unverified"], 1);
    for t in [10_200, 10_300] {
        a.tick(t);
    }
    assert!(!a.wants.values().any(|w| w.peer == mallory));
}
#[test]
fn an_own_want_from_the_top_is_ignored() {
    let (mut a, mallory, _) = trio();
    a.udp(
        10_100,
        addr(3),
        &Msg::Want(1, mallory, u64::MAX).encode(mallory, 1),
    );
    a.tick(10_200);
    assert!(!a.out.iter().any(|c| matches!(c, Command::SendUdp(_, b)
        if matches!(Msg::parse(b, 1200), Ok((_, _, Msg::Done(..)))))));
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
        &Msg::Full(0, 1, vec![(victim, huge)]).encode(mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    a.udp(
        10200,
        addr(3),
        &Msg::Done(1, id, victim, 0, huge).encode(mallory, 1),
    );
    assert_eq!(a.db.mark(victim), 0);
    assert_eq!(a.diag["drop.unverified"], 1);
    let path = format!("_to/{}/cmd", hex(&a.db.own));
    let r = signed(4, 5, 0, &path, b"on", 100);
    a.udp(
        10500,
        addr(4),
        &Msg::Rec(1, 0, vec![r.raw.to_vec()]).encode(victim, 1),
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
            &Msg::Rec(seq as u32, 0, vec![r.raw.to_vec()]).encode(victim, 1),
        );
    }
    assert_eq!(a.db.mark(victim), 2);
    assert!(a.status_of(victim).is_none());
    a.udp(
        10100,
        addr(3),
        &Msg::Full(0, 1, vec![(victim, 4)]).encode(mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    assert_eq!(a.wants[&id].from, 2);
    a.udp(
        10200,
        addr(3),
        &Msg::Done(1, id, victim, 2, 2).encode(mallory, 1),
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
        &Msg::Full(0, 1, vec![(root, 1 << 60)]).encode(mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    let from = a.wants[&id].from;
    a.udp(
        10200,
        addr(3),
        &Msg::Done(1, id, root, from, 1 << 60).encode(mallory, 1),
    );
    assert_eq!(a.db.mark(root), 1);
    a.udp(
        10300,
        addr(4),
        &Msg::Full(0, 1, vec![(root, 2)]).encode(victim, 1),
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
        &Msg::Full(0, 1, vec![(victim, 3)]).encode(mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    let r = signed(4, 3, 2, "x", b"v", 100);
    a.udp(
        10200,
        addr(3),
        &Msg::Rec(1, id, vec![r.raw.to_vec()]).encode(mallory, 1),
    );
    a.udp(
        10300,
        addr(3),
        &Msg::Done(2, id, victim, 0, 3).encode(mallory, 1),
    );
    assert_eq!(a.db.mark(victim), 3);
}
#[test]
fn an_expired_streamed_record_raises_the_done_bound() {
    let (mut a, mallory, victim) = trio();
    a.udp(
        10100,
        addr(3),
        &Msg::Full(0, 1, vec![(victim, 4)]).encode(mallory, 1),
    );
    let id = *a.wants.keys().next().unwrap();
    let r = signed(4, 4, 3, "x", b"v", 5);
    a.udp(
        10200,
        addr(3),
        &Msg::Rec(1, id, vec![r.raw.to_vec()]).encode(mallory, 1),
    );
    assert!(a.db.get(victim, "x").is_none());
    a.udp(
        10300,
        addr(3),
        &Msg::Done(2, id, victim, 0, 4).encode(mallory, 1),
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
    let full = |t| a_full(t, peer, &offer);
    let mut n = 1;
    for round in 0..3 {
        a.udp(10100 + round * 1000, addr(3), &full(round));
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
                &Msg::Done(n, id, author, 0, 7).encode(peer, 1),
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
        &Msg::Rec(n, id, vec![r.raw.to_vec()]).encode(peer, 1),
    );
    a.udp(
        13001,
        addr(3),
        &Msg::Done(n + 1, id, good, 0, 7).encode(peer, 1),
    );
    assert_eq!(a.db.mark(good), 7);
}
fn a_full(_round: u64, peer: Id, offer: &[(Id, u64)]) -> Vec<u8> {
    Msg::Full(0, 1, offer.to_vec()).encode(peer, 1)
}
#[test]
fn want_prefers_a_measured_peer() {
    // Both peers offer the same mark of the author "mallory". The peer
    // "victim" has never been measured, so the measured author answers.
    let (mut a, measured, fresh) = trio();
    a.udp(10000, addr(3), &Msg::Sum([0; 16]).encode(measured, 1));
    a.peers.get_mut(&measured).unwrap().srtt = 500;
    a.udp(10100, addr(4), &Msg::Sum([0; 16]).encode(fresh, 1));
    a.offers.entry(fresh).or_default().insert(measured, 3);
    a.udp(
        10200,
        addr(3),
        &Msg::Full(0, 1, vec![(measured, 3)]).encode(measured, 1),
    );
    let w = a.wants.values().find(|w| w.author == measured).unwrap();
    assert_eq!(w.peer, measured);
}
#[test]
fn an_unanswered_want_moves_to_another_peer() {
    let (mut a, measured, other) = trio();
    // Both peers offer the mark of "other"; "measured" wins and stays silent.
    a.udp(10000, addr(3), &Msg::Sum([0; 16]).encode(measured, 1));
    a.peers.get_mut(&measured).unwrap().srtt = 5;
    a.udp(10000, addr(4), &Msg::Sum([0; 16]).encode(other, 1));
    a.peers.get_mut(&other).unwrap().srtt = 50;
    let offer = vec![(other, 3)];
    a.udp(
        10100,
        addr(3),
        &Msg::Full(0, 1, offer.clone()).encode(measured, 1),
    );
    let w = a.wants.values().find(|w| w.author == other).unwrap();
    assert_eq!(w.peer, measured);
    a.udp(
        10200,
        addr(4),
        &Msg::Full(0, 1, vec![(other, 3)]).encode(other, 1),
    );
    a.tick(10100 + WANT_TIMEOUT);
    a.udp(
        10200 + WANT_TIMEOUT,
        addr(3),
        &Msg::Full(0, 1, offer).encode(measured, 1),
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
fn own_status_fits_one_datagram_and_proves_a_new_address() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    a.cfg.mtu = 576;
    for i in 0..40 {
        a.diag.insert(format!("drop.reason{i:02}"), u64::MAX);
    }
    for i in 0..20u8 {
        a.peers.entry([i + 100; 16]).or_default().down = true;
    }
    assert!(a.status(11000).to_string().len() + 119 + HEADER + 12 > 576);
    let new: SocketAddr = ([10, 9, 9, 9], 7400).into();
    a.addrs(11000, vec![new]);
    let r = a.db.get(a.db.own, "_node").unwrap().clone();
    assert!(r.raw.len() + HEADER + 12 <= 576);
    assert!(String::from_utf8_lossy(r.value()).contains("10.9.9.9"));
    pump(&mut a, &mut b, 11000);
    assert_eq!(b.db.get(a.db.own, "_node").map(|x| x.seq), Some(r.seq));
    assert!(!b.diag.contains_key("drop.addr"));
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
    let sum = Msg::Sum(b.digest()).encode(b.db.own, b.cfg.epoch + 1);
    a.udp(11000, b.cfg.addrs[0], &sum);
    assert_eq!(a.mtu(b.db.own), MTU_MIN);
    b.cfg.epoch += 1;
    b.peers.clear();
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
    let mut a = Node::start(a.cfg, &a.db.signed.raw, &snapshot, 12_000, 12_000).unwrap();
    a.reserved(12_000, 13_024);
    assert_eq!(a.mtu(b.db.own), MTU_MIN);
    a.publish(12_000, a.db.own, "x", &[7; 1000], &[], true, None)
        .unwrap();
    a.tick(12_000);
    assert!(a.out.iter().all(|c| match c {
        Command::SendUdp(_, bytes) => bytes.len() <= MTU_MIN,
        _ => true,
    }));
    let sum = Msg::Sum(b.digest()).encode(b.db.own, b.cfg.epoch);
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
    let size = |a: &mut Node, b: &Node| {
        a.out.clear();
        a.udp(
            12000,
            b.cfg.addrs[0],
            &Msg::Sum([0; 16]).encode(b.db.own, 1),
        );
        a.out
            .iter()
            .filter_map(|c| match c {
                Command::SendUdp(_, bytes) if bytes[1] == 5 => Some(bytes.len()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let pages = size(&mut a, &b);
    assert!(pages.len() > 1 && pages.iter().all(|n| *n <= MTU_MIN));
    b.announce();
    pump(&mut a, &mut b, 13000);
    let pages = size(&mut a, &b);
    assert_eq!(pages.len(), 1);
    assert!(pages[0] > MTU_MIN && pages[0] <= 1200);
}
#[test]
fn a_datagram_above_the_own_mtu_is_accepted() {
    let (mut a, _, victim) = trio();
    a.cfg.mtu = MTU_MIN;
    let r = signed(4, 1, 0, "big", &[1; 900], 100);
    let packet = Msg::Rec(1, 0, vec![r.raw.to_vec()]).encode(victim, 1);
    assert!(packet.len() > MTU_MIN);
    a.udp(10100, addr(4), &packet);
    assert!(a.db.get(victim, "big").is_some());
}
#[test]
fn own_status_drops_the_least_preferred_addresses_to_fit() {
    let (mut a, _, _) = trio();
    let long = |i: u16| -> SocketAddr {
        format!("[2001:db8:aaaa:bbbb:cccc:dddd:eeee:{i:04x}]:7400")
            .parse()
            .unwrap()
    };
    let addrs: Vec<_> = (1..=8).map(long).collect();
    a.addrs(11000, addrs.clone());
    let r = a.db.get(a.db.own, "_node").unwrap().clone();
    assert!(r.raw.len() + HEADER + 12 <= MTU_MIN);
    let s: crate::db::Status = serde_json::from_slice(r.value()).unwrap();
    assert!(s.addr.len() < 8 && !s.addr.is_empty());
    assert_eq!(s.addr[..], addrs[..s.addr.len()]);
    assert_eq!(s.mtu, 1200);
    assert!(a.out.iter().any(|c| matches!(c, Command::Log(l)
        if l["event"] == "addr" && l["dropped"].as_array().is_some_and(|d| !d.is_empty()))));
}
#[test]
fn new_address_respects_status_limits() {
    let (mut a, _, victim) = trio();
    let from: SocketAddr = ([10, 9, 9, 9], 7400).into();
    let status = |n: usize, pad: usize| {
        let mut addr: Vec<String> = vec![format!("\"{from}\"")];
        addr.extend((1..n).map(|i| format!("\"10.8.0.{i}:1\"")));
        format!(
            r#"{{"addr":[{}],"at":10,"pad":"{}"}}"#,
            addr.join(","),
            "x".repeat(pad)
        )
    };
    let send = |a: &mut Node, seq, value: String, n| {
        let r = signed(4, seq, seq - 1, "_node", value.as_bytes(), 100);
        a.udp(
            10100 + seq,
            from,
            &Msg::Rec(n, 0, vec![r.raw.to_vec()]).encode(victim, 1),
        );
    };
    send(&mut a, 1, status(9, 0), 1);
    assert_eq!(a.diag["drop.addr"], 1);
    assert!(a.db.get(victim, "_node").is_none());
    send(&mut a, 2, status(8, 0), 1);
    assert_eq!(a.db.get(victim, "_node").unwrap().seq, 2);
}
fn status_record(k: u8, seq: u64, addrs: &[SocketAddr]) -> Record {
    let list: Vec<_> = addrs.iter().map(|x| format!("\"{x}\"")).collect();
    let value = format!(r#"{{"addr":[{}],"at":10}}"#, list.join(","));
    signed(k, seq, seq - 1, "_node", value.as_bytes(), 100)
}
#[test]
fn a_status_cannot_take_another_members_address() {
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 4], 7400).into();
    // The victim moves to an address outside the manifest and proves it.
    let r = status_record(4, 1, &[x]);
    a.udp(
        10100,
        x,
        &Msg::Rec(0, 0, vec![r.raw.to_vec()]).encode(victim, 1),
    );
    assert!(a.routes[&victim].contains(&x));
    // Mallory claims both the victim's addresses.
    let r = status_record(3, 1, &[addr(3), addr(4), x]);
    a.udp(
        10200,
        addr(3),
        &Msg::Rec(0, 0, vec![r.raw.to_vec()]).encode(mallory, 1),
    );
    assert!(a.db.get(mallory, "_node").is_some());
    assert_eq!(a.routes[&mallory], vec![addr(3)]);
    a.udp(10300, x, &Msg::Sum(a.digest()).encode(victim, 1));
    a.udp(10300, addr(4), &Msg::Sum(a.digest()).encode(victim, 1));
    assert_eq!(a.diag.get("drop.addr"), None);
    // Once the victim leaves the address, Mallory may claim it.
    let r = status_record(4, 2, &[addr(4)]);
    a.udp(
        10400,
        addr(4),
        &Msg::Rec(0, 0, vec![r.raw.to_vec()]).encode(victim, 1),
    );
    assert!(a.routes[&mallory].contains(&x));
}
#[test]
fn a_contested_address_goes_to_the_member_that_proves_it() {
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 4], 7400).into();
    // Both statuses arrive without any datagram from the address, as after a restore.
    a.db.accept(status_record(4, 1, &[x]), 10).unwrap();
    a.db.accept(status_record(3, 1, &[addr(3), x]), 10).unwrap();
    a.routes();
    assert!(!a.routes[&victim].contains(&x) && !a.routes[&mallory].contains(&x));
    let r = status_record(4, 2, &[x]);
    a.udp(
        10100,
        x,
        &Msg::Rec(0, 0, vec![r.raw.to_vec()]).encode(victim, 1),
    );
    assert!(a.routes[&victim].contains(&x) && !a.routes[&mallory].contains(&x));
}
#[test]
fn a_proof_takes_an_address_from_an_earlier_claim() {
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 4], 7400).into();
    // Mallory's claim is stored first, the victim's status arrives relayed.
    a.db.accept(status_record(3, 1, &[addr(3), x]), 10).unwrap();
    a.routes();
    a.db.accept(status_record(4, 1, &[x]), 10).unwrap();
    a.routes();
    assert!(a.routes[&mallory].contains(&x));
    let r = status_record(4, 2, &[x]);
    a.udp(
        10100,
        x,
        &Msg::Rec(0, 0, vec![r.raw.to_vec()]).encode(victim, 1),
    );
    assert!(a.routes[&victim].contains(&x) && !a.routes[&mallory].contains(&x));
    a.udp(10200, x, &Msg::Sum(a.digest()).encode(victim, 1));
    assert_eq!(a.diag.get("drop.addr"), None);
    // Mallory cannot send from the address, and its manifest entry stays its own.
    let r = status_record(4, 3, &[x, addr(3)]);
    a.udp(
        10300,
        addr(3),
        &Msg::Rec(0, 0, vec![r.raw.to_vec()]).encode(victim, 1),
    );
    assert_eq!(a.diag["drop.addr"], 1);
}
#[test]
fn an_address_moves_to_a_new_member() {
    let (mut a, mallory, victim) = trio();
    let x: SocketAddr = ([10, 9, 9, 4], 7400).into();
    let r = status_record(4, 1, &[x]);
    a.udp(
        10100,
        x,
        &Msg::Rec(0, 0, vec![r.raw.to_vec()]).encode(victim, 1),
    );
    assert!(a.routes[&victim].contains(&x));
    // The victim went offline; the address now belongs to Mallory's host.
    let r = status_record(3, 1, &[x]);
    a.udp(
        10200,
        x,
        &Msg::Rec(0, 0, vec![r.raw.to_vec()]).encode(mallory, 1),
    );
    assert!(a.routes[&mallory].contains(&x) && !a.routes[&victim].contains(&x));
    a.udp(10300, x, &Msg::Sum(a.digest()).encode(victim, 1));
    assert_eq!(a.diag["drop.addr"], 1);
}
