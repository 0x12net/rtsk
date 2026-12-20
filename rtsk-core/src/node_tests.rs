use super::*;
use crate::manifest::{Member, Rule};
fn addr(i: u8) -> SocketAddr {
    ([10, 1, 1, i], 7400).into()
}
fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
}
fn pair() -> (Node, Node) {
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
    assert_eq!(a.done(peer, id, peer, 0, u64::MAX), Err("stream"));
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
    let (mut a, mut b) = pair();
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
fn matching_digest_still_repairs_a_gap_before_the_restart_announcement() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10_000);
    let own = a.db.own;
    let snapshot = a.snapshot();
    // A prior incarnation was isolated when it announced itself. Its next
    // publication reached B, but B could not advance past the missing link.
    a.announce();
    a.publish(11_000, own, "survives", b"sent", &[], true, None)
        .unwrap();
    b.db.accept(a.db.get(own, "survives").unwrap().clone(), 11)
        .unwrap();
    let mut cfg = a.cfg;
    cfg.epoch += 1;
    let mut a = Node::start(cfg, &a.db.signed.raw, &snapshot, 12_000, 12_000).unwrap();
    a.reserved(12_000, 13_024);
    pump(&mut a, &mut b, 12_000);
    assert_eq!(a.digest(), b.digest());
    b.summaries();
    pump(&mut a, &mut b, 13_000);
    assert_eq!(
        a.db.get(own, "survives").map(|r| r.value()),
        Some(b"sent".as_slice())
    );
}
