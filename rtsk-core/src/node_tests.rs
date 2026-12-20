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
