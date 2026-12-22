//! Sync by the path hash tree: the tree, the exchange in both roles,
//! partner choice and times, refusal memory, lost data and lifetimes.
use super::*;
use crate::{
    manifest::Member,
    node::{Command, Config, Node, Now, tests::*},
    tree::Tree,
};
use proptest::prelude::*;
/// No sync of its own: only the ones a test starts.
fn calm(n: &mut Node) {
    n.sync.run = None;
    n.sync.due = u64::MAX;
    n.sync.reconnect = u64::MAX;
    n.sync.opened.clear();
}
/// The states of the syncs `n` ran, in order.
fn ends(n: &Node) -> Vec<String> {
    n.out
        .iter()
        .filter_map(|c| match c {
            Command::Log(l) if l["event"] == "sync" && l["state"] != "start" => {
                Some(l["state"].as_str().unwrap().to_string())
            }
            _ => None,
        })
        .collect()
}
/// One sync started by `x` with `y`, run to its end; returns the time.
fn one_sync(x: &mut Node, y: &mut Node, t: u64) -> (u64, String) {
    calm(x);
    calm(y);
    x.out.clear();
    x.begin(y.db.own);
    let mut t = t;
    while x.sync.run.is_some() {
        exchange(x, y, t);
        t += 20;
        assert!(t < 1 << 40, "sync never ended");
    }
    let state = ends(x).pop().unwrap();
    (t, state)
}
/// One tick of both with every datagram delivered.
fn exchange(x: &mut Node, y: &mut Node, t: u64) {
    step_at(x, y, ms(t));
    step_at(y, x, ms(t));
}
/// One tick of `a`, its datagrams delivered to `b`.
fn step_at(a: &mut Node, b: &mut Node, now: Now) {
    a.tick(now);
    let out = std::mem::take(&mut a.out);
    for cmd in out {
        match cmd {
            Command::SendUdp(_, d) => b.udp(now, a.cfg.addrs[0], &d),
            Command::Probe(to) => a.route_mtu(now, to, ROUTE),
            c => a.out.push(c),
        }
    }
}
fn version(k: u8, seq: u64, path: &str, tomb: bool) -> Record {
    Record::sign(
        &key(k),
        seq,
        Write {
            path,
            value: if tomb { b"" } else { b"v" },
            props: &[],
            flags: if tomb { 3 } else { 2 },
            expires: 100_000,
        },
    )
    .unwrap()
}
fn hashes(n: &Node) -> BTreeMap<Topic, Id> {
    n.db.records
        .iter()
        .map(|(t, r)| (t.clone(), r.hash))
        .collect()
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    /// The tree equals a recomputation over the base after any stores,
    /// replacements and GCs, and its root is the XOR of the record hashes.
    #[test]
    fn tree_hash_equals_a_recomputation(ops in proptest::collection::vec((0u8..2, 0u16..40, 0u64..400, 0u8..3), 1..200)) {
        let (mut d, _) = crate::db::tests::fixture();
        d.manifest.nodes.push(Member {
            key: hex(key(3).verifying_key().as_bytes()),
            name: "other".into(),
            addr: vec![],
            tags: vec![],
            accept_to: vec![],
        });
        d.refresh();
        let mut now = 10;
        for (i, (author, topic, life, kind)) in ops.into_iter().enumerate() {
            let k = if author == 0 { 1 } else { 3 };
            let path = format!("t/{}/{topic}", topic % 3);
            let r = Record::sign(&key(k), 1 + i as u64, Write {
                path: &path, value: if kind == 2 { b"" } else { b"v" }, props: &[],
                flags: if kind == 2 { 3 } else { 2 }, expires: now + life,
            }).unwrap();
            let _ = d.accept(r, now);
            now += 3;
            if kind == 0 {
                d.gc(now);
            }
        }
        d.gc(now);
        let mut again = Tree::default();
        let mut xor = [0u8; 16];
        for ((a, p), r) in &d.records {
            if r.expires > now + TREE_MARGIN {
                again.insert(a, p, r.seq, r.hash);
                for (x, y) in xor.iter_mut().zip(r.hash) { *x ^= y }
            }
        }
        prop_assert_eq!(&d.tree, &again);
        prop_assert_eq!(d.tree.root(), xor);
    }
    /// Any difference between two bases, in either direction, older and
    /// newer versions and tombstones, many children (NODE in parts) or few
    /// (FLAT), is gone after one sync.
    #[test]
    fn any_difference_converges_in_one_sync(ops in proptest::collection::vec((0u8..2, 0u64..150, 0u8..4, 0u8..4), 0..160)) {
        let (mut a, mut b) = pair();
        pump(&mut a, &mut b, 10000);
        for (author, i, sa, sb) in ops {
            let k = if author == 0 { 1 } else { 3 };
            let path = match i % 3 {
                0 => format!("t{i}"),
                1 => format!("d/{}/{i}", i % 5),
                _ => format!("d/{i}"),
            };
            for (n, s) in [(&mut a, sa), (&mut b, sb)] {
                if s > 0 {
                    let _ = n.db.accept(version(k, 1 + i * 4 + u64::from(s), &path, s == 3), 11);
                }
            }
        }
        let (_, state) = one_sync(&mut a, &mut b, 11000);
        prop_assert_eq!(state, "complete");
        prop_assert_eq!(a.tree_root(), b.tree_root());
        prop_assert_eq!(hashes(&a), hashes(&b));
    }
}
/// Both ways in one sync, with paging of NODE replies.
#[test]
fn one_sync_moves_records_both_ways() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    for i in 0..200 {
        a.db.accept(version(1, 1 + i, &format!("a{i}"), false), 11)
            .unwrap();
        b.db.accept(version(3, 1 + i, &format!("b{i}"), false), 11)
            .unwrap();
    }
    let (_, state) = one_sync(&mut a, &mut b, 11000);
    assert_eq!(state, "complete");
    assert_eq!(hashes(&a), hashes(&b));
    let (_, state) = one_sync(&mut a, &mut b, 20000);
    assert_eq!(state, "complete");
}
/// A record refused by the own rules is not asked for again while the
/// memory holds it.
#[test]
fn refused_records_are_not_requested_again() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    // A holds QUOTA_TOPICS topics of B, B another one.
    for i in 0..QUOTA_TOPICS as u64 {
        a.db.accept(version(3, 1 + i, &format!("t{i}"), false), 11)
            .unwrap();
    }
    b.db.accept(version(3, 999, "x/over", false), 11).unwrap();
    let records = |n: &Node| n.diag.get("drop.quota").copied().unwrap_or(0);
    let (t, _) = one_sync(&mut a, &mut b, 11000);
    assert_eq!(records(&a), 1);
    assert_eq!(a.sync.refused.len(), 1);
    let (_, state) = one_sync(&mut a, &mut b, t);
    assert_eq!(state, "complete");
    assert_eq!(records(&a), 1, "asked again");
    // A new manifest empties the memory.
    let mut m = a.db.manifest.clone();
    m.serial += 1;
    a.load(ms(t + 100), &m.sign(&key(2)).unwrap()).unwrap();
    assert!(a.sync.refused.is_empty());
}
/// Manifests travel in the opening: the newer side sends its own, the
/// sync opens again once and completes.
#[test]
fn the_opening_exchanges_manifests() {
    for initiator_newer in [true, false] {
        let (mut a, mut b) = pair();
        pump(&mut a, &mut b, 10000);
        let mut m = a.db.manifest.clone();
        m.serial += 1;
        let r = Record::parse(&m.sign(&key(2)).unwrap()).unwrap();
        // Installed without its push.
        let newer = if initiator_newer { &mut a } else { &mut b };
        newer.db.install(r.clone()).unwrap();
        newer
            .db
            .accept(
                version(if initiator_newer { 1 } else { 3 }, 50, "after", false),
                11,
            )
            .unwrap();
        let (_, state) = one_sync(&mut a, &mut b, 11000);
        assert_eq!(state, "complete", "{initiator_newer}");
        assert_eq!(a.db.signed.hash, r.hash);
        assert_eq!(b.db.signed.hash, r.hash);
        assert_eq!(hashes(&a), hashes(&b));
    }
}
/// The responder answers an OPEN within T/2 of the last one it answered
/// with equal manifests busy; a busy answer does not move that time; the
/// initiator walks on.
#[test]
fn busy_within_half_a_period() {
    let (mut a, mallory, _) = trio();
    calm(&mut a);
    let manifest = (a.db.signed.seq, a.db.signed.hash);
    let open = |n, m: (u64, Id)| Msg::Sync(n, 0, Op::Open(m.0, m.1, false));
    // The busy flag of the ROOT answering query `n`, with everything
    // in flight acknowledged first.
    let busy = |a: &mut Node, n: u32| {
        let ack = Msg::Ack(vec![(1, 1000)], 8).to(a, mallory);
        a.udp(ms(a.now), addr(3), &ack);
        a.tick(ms(a.now));
        sent(a).iter().find_map(|(_, d)| {
            let q = u32::from_be_bytes(d[PREFIX + 4..PREFIX + 8].try_into().unwrap());
            (d[1] == SYNC && q == n).then(|| d[d.len() - MAC - 1])
        })
    };
    a.udp(ms(10000), addr(3), &open(1, manifest).to(&a, mallory));
    assert_eq!(busy(&mut a, 1), Some(0));
    a.udp(
        ms(10000 + PERIOD / 2 - 1),
        addr(3),
        &open(2, manifest).to(&a, mallory),
    );
    assert_eq!(busy(&mut a, 2), Some(1));
    // A query without a sync, and a different manifest: no time moves.
    let desc = Msg::Sync(3, 0, Op::Desc(vec![], vec![]));
    a.udp(ms(10000 + PERIOD / 2 - 1), addr(3), &desc.to(&a, mallory));
    assert_eq!(a.diag["drop.sync"], 1);
    a.udp(
        ms(10000 + PERIOD / 2),
        addr(3),
        &open(4, manifest).to(&a, mallory),
    );
    assert_eq!(busy(&mut a, 4), Some(0));
    // A repeated DESC is dropped.
    for n in [5, 6] {
        a.udp(
            ms(10000 + PERIOD / 2),
            addr(3),
            &Msg::Sync(n, 0, Op::Desc(vec![], vec![])).to(&a, mallory),
        );
    }
    assert_eq!(a.diag["drop.sync"], 2);
}
/// Initiator: a busy ROOT, a silent partner or a ring member down make it
/// walk on in ring order, each member once per sync time; a reply that
/// answers nothing is `sync`.
#[test]
fn timeouts_and_the_walk() {
    let (mut a, mallory, victim) = trio();
    calm(&mut a);
    let ring: Vec<Id> = a.db.members.keys().copied().collect();
    let own = a.db.own;
    let after = |x: Id| ring[(ring.iter().position(|y| *y == x).unwrap() + 1) % ring.len()];
    let (first, second) = (after(own), after(after(own)));
    assert!([first, second].contains(&mallory) && [first, second].contains(&victim));
    a.out.clear();
    a.begin(first);
    assert!(a.sync.run.as_ref().unwrap().opened);
    a.tick(ms(10000));
    // An unasked reply.
    let stray = Msg::Sync(1, 77, Op::Done);
    a.udp(ms(10001), addr(3), &stray.to(&a, first));
    assert_eq!(a.diag["drop.sync"], 1);
    // No answer within SYNC_TIMEOUT of the last fresh datagram, the stray
    // one: failed, the next member is tried.
    a.tick(ms(10000 + SYNC_TIMEOUT));
    assert!(ends(&a).is_empty());
    a.tick(ms(10001 + SYNC_TIMEOUT));
    assert_eq!(ends(&a), ["failed"]);
    let run = a.sync.run.as_ref().unwrap();
    assert_eq!(run.peer, second);
    // A busy ROOT fails it too; the walk is back at the node: it stops.
    let q = *run.open.keys().next().unwrap();
    let root = Msg::Sync(9, q, Op::Root(a.db.signed.seq, a.db.signed.hash, true));
    a.udp(ms(10000 + SYNC_TIMEOUT + 10), addr(4), &root.to(&a, second));
    assert!(a.sync.run.is_none());
    assert_eq!(ends(&a), ["failed", "failed"]);
    // An acknowledgement restarts the timeout; a sync that runs for
    // max(T, SYNC_LONG) ends incomplete, not one that runs for T.
    a.begin(first);
    let t0 = 20000 + SYNC_TIMEOUT;
    a.tick(ms(t0));
    let limit = PERIOD.max(SYNC_LONG);
    for t in (t0..t0 + limit).step_by(SYNC_TIMEOUT as usize / 2) {
        let ack = Msg::Ack(vec![(1, 1000)], 8);
        a.udp(ms(t), addr(3), &ack.to(&a, first));
        a.tick(ms(t));
        // The sync started at the last datagram, 25010 ms.
        if t >= t0 + PERIOD && t < 25010 + limit {
            assert_eq!(ends(&a), ["failed", "failed"], "ended at {t}");
        }
    }
    a.tick(ms(t0 + limit));
    assert_eq!(ends(&a).last().unwrap(), "incomplete");
    // After the first complete sync, a sync that runs for T ends
    // incomplete: a partner cannot hold the sync times longer.
    a.sync.first = true;
    a.out.clear();
    a.begin(first);
    let t1 = t0 + limit + SYNC_TIMEOUT;
    for t in (t1..=t1 + PERIOD).step_by(SYNC_TIMEOUT as usize / 2) {
        let ack = Msg::Ack(vec![(1, 1000)], 8);
        a.udp(ms(t), addr(3), &ack.to(&a, first));
        a.tick(ms(t));
    }
    a.tick(ms(t1 + PERIOD + 10));
    assert_eq!(ends(&a), ["incomplete"]);
    assert!(a.sync.run.is_none());
}
#[test]
fn an_incomplete_first_sync_tries_the_next_member() {
    let (a, x, y) = trio();
    let mut a = restart_from(&a, &[], 9, 10000);
    session(&mut a, x);
    session(&mut a, y);
    let first = a.sync.run.as_ref().unwrap().peer;
    let second = a.ring_after(first).unwrap();
    a.sync_ready(first);
    // Keep the OPEN alive past the ordinary query timeout and several
    // first-contact rounds, but never finish the exchange.
    let limit = 10000 + PERIOD.max(SYNC_LONG);
    let mut slow = Liar { id: first, n: 0 };
    for t in (10000..limit).step_by(SYNC_TIMEOUT as usize / 2) {
        slow.ack(&mut a, t);
        a.tick(ms(t));
    }
    a.tick(ms(limit));
    assert_eq!(ends(&a), ["incomplete"]);
    assert!(a.lost);
    assert_eq!(a.sync.run.as_ref().unwrap().peer, second);

    let mut partner = Liar { id: second, n: 0 };
    let root = Op::Root(a.db.signed.seq, a.db.signed.hash, false);
    let q = query(&a, |q| *q == Query::Open);
    partner.reply(&mut a, limit, q, root);
    for _ in 0..2 {
        let q = query(&a, |q| matches!(q, Query::Desc(..)));
        partner.reply(&mut a, limit, q, Op::Node(false, None, vec![]));
    }
    a.tick(ms(limit + 10));
    assert_eq!(ends(&a), ["incomplete", "complete"]);
    assert!(a.sync.first && !a.lost);
}

/// Before the first complete sync the ring partner every round; after it,
/// every SYNC_RANDOM-th sync time a random member that is not down.
#[test]
fn a_random_partner_every_fourth_time() {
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
    let cfg = Config {
        key: key(1),
        roots: m.root_keys.clone(),
        seed: [1; 32],
        addrs: vec![addr(1)],
        bootstrap: vec![],
        debug: true,
        floor: 0,
    };
    let mut n = Node::start(cfg, &m.sign(&key(2)).unwrap(), &[], 1000, ms(10000)).unwrap();
    let own = n.db.own;
    let ring: Vec<Id> = n.db.members.keys().copied().collect();
    let next = ring[(ring.iter().position(|y| *y == own).unwrap() + 1) % ring.len()];
    let down = ring[(ring.iter().position(|y| *y == own).unwrap() + 3) % ring.len()];
    assert_eq!(n.sync.run.as_ref().unwrap().peer, next);
    n.net.peers.entry(down).or_default().down = true;
    n.sync.first = true;
    let mut partners = vec![];
    let mut t = 10000;
    for _ in 0..40 {
        n.sync.run = None;
        n.net.links.clear();
        for p in n.net.peers.values_mut() {
            p.down = false
        }
        t = n.sync.due.max(t);
        n.tick(ms(t));
        partners.push(n.sync.run.as_ref().unwrap().peer);
        n.net.peers.get_mut(&down).unwrap().down = true;
    }
    let mut random = BTreeSet::new();
    for (i, p) in partners.iter().enumerate() {
        if (i + 1) % SYNC_RANDOM as usize == 0 {
            random.insert(*p);
        } else {
            assert_eq!(*p, next, "{i}");
        }
        assert!(*p != own && *p != down);
    }
    assert!(random.len() >= 3, "{random:?}");
}
/// The first sync after a start, from an old snapshot or without data,
/// brings the own records back; new writes supersede the old ones.
#[test]
fn restart_recovers_own_records() {
    for lost in [false, true] {
        let (mut a, mut b) = pair();
        pump(&mut a, &mut b, 10000);
        let own = a.db.own;
        a.publish(ms(10500), own, "k0", b"old", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, 10500);
        let old = a.snapshot();
        for i in 1..4 {
            a.publish(ms(11000), own, &format!("k{i}"), b"1", &[], true, None)
                .unwrap();
        }
        pump(&mut a, &mut b, 11000);
        let high = a.db.top();
        let mut a = restart_from(&a, if lost { &[] } else { &old }, 9, 12000);
        calm(&mut b);
        let (t, state) = one_sync(&mut a, &mut b, 12000);
        assert_eq!(state, "complete");
        assert!(!a.lost);
        for i in 0..4 {
            assert!(a.db.get(own, &format!("k{i}")).is_some(), "{lost} k{i}");
        }
        if lost {
            assert_eq!(a.db.next, high + SEQ_GAP);
            let bound = a.db.reserve().unwrap();
            a.reserved(ms(t), bound);
        }
        a.publish(ms(t), own, "k0", b"new", &[], true, None)
            .unwrap();
        pump(&mut a, &mut b, t);
        assert_eq!(b.db.get(own, "k0").unwrap().value(), b"new");
        assert_eq!(a.db.clones + b.db.clones, 0);
    }
}
/// D-20: a deletion outlives what it deletes. A node that comes back from
/// an old snapshot after the tombstone's original APP_TTL gets the
/// tombstone, and the deleted value does not return.
#[test]
fn a_deleted_record_does_not_return_after_app_ttl() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let own = a.db.own;
    a.publish(ms(10500), own, "x", b"v", &[], true, Some(TTL_MAX as u32))
        .unwrap();
    pump(&mut a, &mut b, 10500);
    let stale = b.snapshot();
    let long = a.db.get(own, "x").unwrap().expires;
    a.publish(ms(11000), own, "x", b"", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 11000);
    let tomb = a.db.get(own, "x").unwrap().clone();
    assert!(tomb.flags & 1 == 1 && tomb.expires >= long);
    // Four days on, B comes back from the old snapshot.
    let day = 4 * 86400;
    let later = |t: u64| Now {
        mono: t,
        unix: t / 1000 + day,
    };
    a.tick(later(20000));
    assert_eq!(a.db.get(own, "x").unwrap().hash, tomb.hash);
    let mut b = restart_from(&b, &stale, 7, 20000);
    b.tick(later(20000));
    assert_eq!(b.db.get(own, "x").unwrap().value(), b"v");
    calm(&mut a);
    calm(&mut b);
    b.begin(own);
    for t in (20000..40000).step_by(20) {
        step_at(&mut a, &mut b, later(t));
        step_at(&mut b, &mut a, later(t));
    }
    assert_eq!(a.db.get(own, "x").unwrap().hash, tomb.hash);
    assert_eq!(b.db.get(own, "x").unwrap().hash, tomb.hash);
}
/// D-22: a GC tombstone refused locally keeps shadow_until and is tried
/// again at the next GC. An author at QUOTA_TOMBSTONES signs no deletion.
#[test]
fn a_gc_tombstone_is_retried() {
    let (mut a, _) = pair();
    let own = a.db.own;
    a.publish(ms(11000), own, "x", b"long", &[], true, Some(86400))
        .unwrap();
    a.publish(ms(11000), own, "x", b"short", &[], true, Some(5))
        .unwrap();
    // The sequence reservation runs out and its answer is late.
    a.db.bound = a.db.next;
    a.tick(ms(11000 + 5000 + GC_PERIOD));
    assert_eq!(a.db.get(own, "x").unwrap().value(), b"short");
    assert!(a.db.shadow.contains_key("x"));
    a.tick(ms(11000 + 5000 + 2 * GC_PERIOD));
    assert_eq!(a.db.get(own, "x").unwrap().value(), b"short");
    let bound = a.db.reserve().unwrap();
    a.reserved(ms(30000), bound);
    a.tick(ms(11000 + 5000 + 3 * GC_PERIOD));
    let r = a.db.get(own, "x").unwrap();
    assert!(r.flags & 1 == 1 && r.expires >= 11 + 86400);
    // The tombstone quota: "x" and QUOTA_TOMBSTONES - 1 deletions.
    a.db.bound = a.db.next + (1 << 20);
    for i in 1..QUOTA_TOMBSTONES {
        a.publish(ms(40000), own, &format!("d{i}"), b"", &[], true, None)
            .unwrap();
    }
    assert_eq!(
        a.publish(ms(40000), own, "one-more", b"", &[], true, None),
        Err(Reason::Quota)
    );
}
/// Expired records are kept, out of the tree and of every reply, also
/// after a restore from a snapshot, until expiry + TREE_MARGIN +
/// CLOCK_SKEW.
#[test]
fn kept_expired_records() {
    let (mut a, b) = pair();
    let own = b.db.own;
    let r = signed(3, 5, "short", b"v", 100);
    a.db.accept(r.clone(), 11).unwrap();
    a.tick(ms(101_000));
    assert!(a.db.get(own, "short").is_some() && a.db.tree.own(&own, "short").is_none());
    let v = vec![own.to_vec()];
    assert_eq!(
        Node::describe(&a.db.tree, &v, &[], 1200).0,
        Op::Flat(vec![])
    );
    let mut a = restart_from(&a, &a.snapshot(), 5, 102_000);
    assert!(a.db.get(own, "short").is_some() && a.db.tree.own(&own, "short").is_none());
    assert_eq!(
        Node::describe(&a.db.tree, &v, &[], 1200).0,
        Op::Flat(vec![])
    );
    // A WANT of it sends nothing.
    session(&mut a, own);
    a.udp(
        ms(102_000),
        addr(3),
        &Msg::Sync(1, 0, Op::Open(a.db.signed.seq, a.db.signed.hash, true)).to(&a, own),
    );
    assert!(a.sync.answers.contains_key(&own), "the OPEN made no sync");
    let want = Msg::Sync(2, 0, Op::Want(topic(&own, "short"), false));
    a.out.clear();
    a.udp(ms(102_001), addr(3), &want.to(&a, own));
    a.tick(ms(102_100));
    let out = sent(&mut a);
    assert!(out.iter().all(|(_, d)| d[1] != 1));
    // The WANT was answered: a DONE for query 2.
    assert!(out.iter().any(|(_, d)| {
        d[1] == SYNC && d[PREFIX + 4..PREFIX + 8] == 2u32.to_be_bytes() && d[PREFIX + 8] == 7
    }));
    a.tick(ms((100 + TREE_MARGIN + CLOCK_SKEW) * 1000 - 1));
    assert!(a.db.get(own, "short").is_some());
    a.tick(ms((100 + TREE_MARGIN + CLOCK_SKEW) * 1000 + GC_PERIOD));
    assert!(a.db.get(own, "short").is_none());
}
/// Mallory's side of a sync `a` runs with it: replies with fresh message
/// IDs in `a`'s session with mallory.
struct Liar {
    id: Id,
    n: u32,
}
impl Liar {
    fn send(&mut self, a: &mut Node, t: u64, m: impl FnOnce(u32) -> Msg) {
        self.n += 1;
        let d = m(self.n).to(a, self.id);
        a.udp(ms(t), addr(3), &d);
    }
    fn reply(&mut self, a: &mut Node, t: u64, q: u32, op: Op) {
        self.send(a, t, |n| Msg::Sync(n, q, op))
    }
    /// Every datagram of `a` so far acknowledged.
    fn ack(&mut self, a: &mut Node, t: u64) {
        let d = Msg::Ack(vec![(1, 60000)], 64).to(a, self.id);
        a.udp(ms(t), addr(3), &d);
    }
}
/// The unanswered query of the sync `a` runs that matches `f`.
fn query(a: &Node, f: impl Fn(&Query) -> bool) -> u32 {
    let run = a.sync.run.as_ref().unwrap();
    *(run.open.iter()).find(|(_, (q, _))| f(q)).unwrap().0
}
/// A sync of `a` with mallory, opened with equal manifests: the DESC of
/// the root is out.
fn liar_open() -> (Node, Liar) {
    let (mut a, mallory, _) = trio();
    calm(&mut a);
    session(&mut a, mallory);
    let mut liar = Liar { id: mallory, n: 0 };
    a.begin(mallory);
    let q = query(&a, |q| *q == Query::Open);
    let root = Op::Root(a.db.signed.seq, a.db.signed.hash, false);
    liar.reply(&mut a, 10000, q, root);
    (a, liar)
}
/// Answer every query of `a` with nothing until its sync ends; the state.
fn answer_nothing(a: &mut Node, liar: &mut Liar, mut t: u64) -> String {
    while let Some(run) = a.sync.run.as_ref().filter(|r| r.peer == liar.id) {
        let open: Vec<(u32, Query)> = (run.open.iter())
            .map(|(n, (q, _))| (*n, q.clone()))
            .collect();
        liar.ack(a, t);
        for (n, q) in open {
            let op = match q {
                Query::Want(..) => Op::Done,
                _ => Op::Node(false, None, vec![]),
            };
            liar.reply(a, t, n, op)
        }
        a.tick(ms(t));
        t += 10;
        assert!(t < 10000 + PERIOD, "the sync did not end");
    }
    ends(a).pop().unwrap()
}
fn invented(i: u32) -> Vec<u8> {
    let mut s = [0xEEu8; 16];
    s[..4].copy_from_slice(&i.to_be_bytes());
    s.to_vec()
}
/// A partner that lists invented children in NODE parts or invented
/// records in a FLAT grows no queue past SYNC_QUERIES; the sync ends
/// incomplete.
#[test]
fn a_lying_partner_cannot_grow_the_queries() {
    // A NODE part with `more` set and more invented authors than the
    // queries left.
    let (mut a, mut liar) = liar_open();
    let q = query(&a, |q| *q == Query::Desc(vec![], vec![]));
    let room = |a: &Node| {
        let r = a.sync.run.as_ref().unwrap();
        r.todo.len() + r.queries
    };
    a.sync.run.as_mut().unwrap().queries = SYNC_QUERIES - 1000;
    let children = (0..1500).map(|i| (invented(i), [7; 16])).collect();
    liar.reply(&mut a, 10010, q, Op::Node(true, None, children));
    assert_eq!(room(&a), SYNC_QUERIES);
    assert_eq!(answer_nothing(&mut a, &mut liar, 10020), "incomplete");
    // A FLAT of an author vertex with invented records.
    let (mut a, mut liar) = liar_open();
    let m = liar.id;
    a.db.accept(signed(3, 5, "x", b"v", 100_000), 10).unwrap();
    let q = query(&a, |q| *q == Query::Desc(vec![], vec![]));
    liar.reply(
        &mut a,
        10010,
        q,
        Op::Node(false, None, vec![(m.to_vec(), [7; 16])]),
    );
    let q = query(&a, |q| *q == Query::Desc(vec![m.to_vec()], vec![]));
    a.sync.run.as_mut().unwrap().queries = SYNC_QUERIES - 50;
    let list = (0..1000)
        .map(|i| (format!("r{i:04}"), 1, [7; 16]))
        .collect();
    liar.reply(&mut a, 10020, q, Op::Flat(list));
    assert!(room(&a) <= SYNC_QUERIES, "{}", room(&a));
    assert_eq!(answer_nothing(&mut a, &mut liar, 10030), "incomplete");
}
/// A WANT whose records keep streaming for longer than SYNC_TIMEOUT, with
/// nothing of the initiator to acknowledge, waits for its DONE.
#[test]
fn a_streaming_answer_outlives_the_timeout() {
    let (mut a, mut liar) = liar_open();
    let m = liar.id;
    let q = query(&a, |q| *q == Query::Desc(vec![], vec![]));
    liar.reply(
        &mut a,
        10010,
        q,
        Op::Node(false, None, vec![(m.to_vec(), [7; 16])]),
    );
    let want = query(&a, |q| matches!(q, Query::Want(..)));
    a.tick(ms(10020));
    liar.ack(&mut a, 10030);
    let mut t = 10030;
    for i in 0..3 * SYNC_TIMEOUT / 1000 {
        t += 1000;
        let r = signed(3, 1 + i, &format!("s{i}"), b"v", 100_000);
        liar.send(&mut a, t, |n| Msg::Rec(n, vec![r.raw.to_vec()]));
        a.tick(ms(t));
        assert!(a.sync.run.is_some(), "{:?}", ends(&a));
    }
    liar.reply(&mut a, t, want, Op::Done);
    a.tick(ms(t + 10));
    assert_eq!(ends(&a), ["complete"]);
    assert!(a.db.get(m, "s0").is_some());
}
#[test]
fn a_refused_own_record_raises_the_next_sequence() {
    let (a, mut b) = pair();
    let mut a = restart_from(&a, &[], 9, 12000);
    let high = SEQ_GAP + 100;
    // The partner accepted this record with its clock further ahead.
    let r = signed(1, high, "future", b"v", 1000 + TTL_MAX + CLOCK_SKEW);
    b.db.accept(r, 1000).unwrap();
    let (_, state) = one_sync(&mut a, &mut b, 12000);
    assert_eq!(state, "complete");
    assert_eq!(a.diag["drop.future"], 1);
    assert!(!a.lost);
    assert_eq!(a.db.next, high + SEQ_GAP);
}

/// A node without its seq file that holds an old snapshot completes its
/// first sync: the DESC of its own author vertex asked first is not asked
/// again from the root's NODE.
#[test]
fn seq_file_lost_old_snapshot_present() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let own = a.db.own;
    a.publish(ms(10500), own, "k0", b"old", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 10500);
    let old = a.snapshot();
    a.publish(ms(11000), own, "k1", b"new", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 11000);
    let high = a.db.top();
    let cfg = Config {
        key: a.cfg.key.clone(),
        roots: a.cfg.roots.clone(),
        seed: [9; 32],
        addrs: a.cfg.addrs.clone(),
        bootstrap: vec![],
        debug: true,
        floor: 0,
    };
    let mut a = Node::start(cfg, &a.db.signed.raw, &old, 0, ms(12000)).unwrap();
    assert!(a.lost && a.db.get(own, "k0").is_some());
    let (_, state) = one_sync(&mut a, &mut b, 12000);
    assert_eq!(state, "complete");
    assert_eq!(a.diag.get("drop.sync"), None);
    assert_eq!(b.diag.get("drop.sync"), None);
    assert!(!a.lost && a.db.get(own, "k1").is_some());
    assert_eq!(a.db.next, high + SEQ_GAP);
}
/// A node without its seq file goes on once its own author vertex is
/// compared, while the rest of a long first sync still runs (a new node
/// that fetches a large base publishes before the base is complete).
#[test]
fn seq_file_lost_waits_only_for_the_own_vertex() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let (own, theirs) = (a.db.own, b.db.own);
    a.publish(ms(10500), own, "k0", b"v", &[], true, None)
        .unwrap();
    pump(&mut a, &mut b, 10500);
    for i in 0..150 {
        b.publish(
            ms(10600),
            theirs,
            &format!("t{i}"),
            &[7; 4000],
            &[],
            true,
            None,
        )
        .unwrap();
    }
    pump(&mut a, &mut b, 10600);
    let high = a.db.top();
    let mut a = restart_from(&a, &[], 9, 12000);
    calm(&mut a);
    calm(&mut b);
    a.begin(theirs);
    let mut t = 12000;
    while a.lost {
        exchange(&mut a, &mut b, t);
        t += 20;
        assert!(a.sync.run.is_some(), "the wait ended only with the sync");
    }
    assert!(a.db.get(own, "k0").is_some());
    assert_eq!(a.db.next, high + SEQ_GAP);
    assert!(
        a.db.records.len() < b.db.records.len(),
        "base already complete"
    );
    while a.sync.run.is_some() {
        exchange(&mut a, &mut b, t);
        t += 20;
    }
    assert_eq!(ends(&a).pop().unwrap(), "complete");
    assert_eq!(a.tree_root(), b.tree_root());
}
/// A node without its seq file whose own author query was left out at
/// SYNC_QUERIES keeps waiting: that sync ends incomplete and settles
/// nothing.
#[test]
fn seq_file_lost_own_vertex_cut_keeps_waiting() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let theirs = b.db.own;
    let mut a = restart_from(&a, &[], 9, 12000);
    calm(&mut a);
    calm(&mut b);
    a.out.clear();
    a.begin(theirs);
    a.sync.run.as_mut().unwrap().queries = SYNC_QUERIES - 1;
    let mut t = 12000;
    while a.sync.run.is_some() {
        exchange(&mut a, &mut b, t);
        t += 20;
        assert!(t < 1 << 40, "sync never ended");
    }
    assert_eq!(ends(&a), ["incomplete"]);
    assert!(a.lost);
}
/// Members without an address are skipped as ring partners and as random
/// ones: syncing goes on with the others.
#[test]
fn a_partner_without_an_address_is_skipped() {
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
    let own = id(key(1).verifying_key().as_bytes());
    let ring: BTreeSet<Id> = (m.nodes.iter())
        .map(|x| id(&unhex(&x.key).unwrap()))
        .collect();
    let ring: Vec<Id> = ring.into_iter().collect();
    let at = |k: usize| ring[(ring.iter().position(|y| *y == own).unwrap() + k) % ring.len()];
    let (mute, next) = (at(1), at(2));
    for x in &mut m.nodes {
        if id(&unhex(&x.key).unwrap()) == mute {
            x.addr.clear()
        }
    }
    let cfg = Config {
        key: key(1),
        roots: m.root_keys.clone(),
        seed: [1; 32],
        addrs: vec![addr(1)],
        bootstrap: vec![],
        debug: true,
        floor: 0,
    };
    let mut n = Node::start(cfg, &m.sign(&key(2)).unwrap(), &[], 1000, ms(10000)).unwrap();
    assert_eq!(n.sync.run.as_ref().unwrap().peer, next);
    n.sync.first = true;
    let mut t = 10000;
    for i in 0..40 {
        n.sync.run = None;
        n.net.links.clear();
        t = n.sync.due.max(t);
        n.tick(ms(t));
        let p = n.sync.run.as_ref().map(|r| r.peer);
        assert!(p.is_some() && p != Some(mute), "{i}");
    }
}
/// The own newer manifest goes to a member whose OPEN claims an older one
/// at most once per T/2.
#[test]
fn the_manifest_goes_once_per_half_period() {
    let (mut a, mallory, _) = trio();
    calm(&mut a);
    session(&mut a, mallory);
    let mut liar = Liar { id: mallory, n: 0 };
    // The manifest goes whole in a REC.
    a.size(addr(3));
    a.route_mtu(ms(10000), addr(3), ROUTE);
    let mut manifests = 0;
    for t in [10000, 10100, 10200, 10000 + PERIOD / 2] {
        liar.send(&mut a, t, |n| Msg::Sync(n, 0, Op::Open(0, [0; 16], false)));
        a.tick(ms(t + 1));
        let raw = a.db.signed.raw.clone();
        manifests += (sent(&mut a).iter())
            .filter(|(_, d)| d.windows(raw.len()).any(|w| *w == raw[..]))
            .count();
        liar.ack(&mut a, t + 2);
    }
    assert_eq!(manifests, 2);
}
/// Refusals decided before the signature is checked are not remembered;
/// a remembered one lasts at most TTL_MAX + CLOCK_SKEW; the memory finds
/// a record at or under a vertex and nothing beside it or past its time.
#[test]
fn the_refusal_memory() {
    let (mut a, _) = pair();
    a.tick(ms(20000));
    let r = signed(3, 5, "d/x", b"v", 100_000);
    for e in [Reason::Member, Reason::Dup, Reason::Sig] {
        a.refuse(&r, e);
    }
    assert!(a.sync.refused.is_empty());
    let mut far = r.clone();
    far.expires = u64::MAX;
    a.refuse(&far, Reason::Stale);
    assert!(a.sync.refused.holds(&r.hash, 20 + TTL_MAX + CLOCK_SKEW - 1));
    assert!(!a.sync.refused.holds(&r.hash, 20 + TTL_MAX + CLOCK_SKEW));
    let b = r.author;
    let under = |a: &Node, p: &str, unix| a.sync.refused.under(&topic(&b, p), unix);
    assert!(a.sync.refused.under(&[b.to_vec()], 20));
    assert!(under(&a, "d", 20) && under(&a, "d/x", 20));
    assert!(!under(&a, "d/x/y", 20) && !under(&a, "d/y", 20) && !under(&a, "e", 20));
    assert!(!a.sync.refused.under(&[], 20 + TTL_MAX + CLOCK_SKEW));
    // When full, the entry that ends first gives way.
    for i in 0..REFUSED_MAX as u64 {
        let mut x = signed(3, 10 + i, &format!("f/{i}"), b"v", 100_000);
        x.expires = 1000 + i;
        x.hash[..8].copy_from_slice(&i.to_be_bytes());
        a.refuse(&x, Reason::Stale);
    }
    assert_eq!(a.sync.refused.len(), REFUSED_MAX);
    assert!(!a.sync.refused.under(&topic(&b, "f/0"), 20));
    assert!(a.sync.refused.under(&topic(&b, "f/1"), 20));
}

#[test]
fn sync_queries_fit_the_smallest_mtu() {
    // The longest request topic, plus the author and a full after segment.
    let path = format!(
        "_to/{}/{}/{}/{}/{}",
        "a".repeat(32),
        "b".repeat(64),
        "c".repeat(64),
        "d".repeat(64),
        "e".repeat(60)
    );
    assert_eq!(path.len(), 292);
    let v = topic(&[1; 16], &path);
    for op in [
        Op::Open(1, [1; 16], false),
        Op::Desc(v.clone(), vec![b'a'; 64]),
        Op::Want(v, true),
        Op::Root(1, [1; 16], true),
        Op::Done,
    ] {
        let m = Msg::Sync(1, if op.query() { 0 } else { 2 }, op);
        let bytes = m.encode([1; 16], [2; 4], 1, &[3; 32]);
        assert!(bytes.len() <= MTU_MIN);
        assert_eq!(
            Msg::parse(&bytes, MTU_MIN, |_| Ok(Some([3; 32])))
                .unwrap()
                .1,
            m
        );
    }
}

#[test]
fn a_lower_mtu_rebuilds_sync_replies() {
    for flat in [true, false] {
        for queued in [true, false] {
            resized_sync(flat, queued, false, false);
            resized_sync(flat, queued, false, true);
        }
    }
}
#[test]
fn a_late_original_of_a_rebuilt_reply_is_ignored() {
    resized_sync(true, false, true, false);
}
/// With `moved` the initiator is at a new address, whose first answer to
/// the probe is the lower MTU.
fn resized_sync(flat: bool, queued: bool, late: bool, moved: bool) {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    calm(&mut a);
    calm(&mut b);
    let (x, y) = (a.db.own, b.db.own);
    let session = tag(&a, y);
    for i in 0..if flat { 10 } else { 23 } {
        b.db.accept(version(3, 2000 + i, &format!("item{i:040}"), false), 11)
            .unwrap();
    }
    let v = vec![y.to_vec()];
    let original = Node::describe(&b.db.tree, &v, &[], ROUTE).0;
    assert_eq!(matches!(original, Op::Flat(_)), flat);
    assert!(matches!(
        Node::describe(&b.db.tree, &v, &[], MTU_MIN).0,
        Op::Node(true, ..)
    ));
    a.out.clear();
    b.out.clear();
    a.begin(y);
    // OPEN and the root DESC. Stop at the DESC of the changed author.
    exchange(&mut a, &mut b, 11000);
    exchange(&mut a, &mut b, 11020);
    let run = a.sync.run.as_ref().unwrap();
    let q = *run
        .open
        .iter()
        .find(|(_, (query, _))| *query == Query::Desc(v.clone(), vec![]))
        .unwrap()
        .0;
    // Deliver the request up to the point just before the responder flushes.
    a.out.clear();
    assert!(b.net.peers.get_mut(&x).unwrap().receive(q, 11021).unwrap());
    b.answer(x, q, Op::Desc(v, vec![])).unwrap();
    let mut old = None;
    if !queued {
        b.flush(x);
        old = sent(&mut b).into_iter().find(|(_, d)| d.len() > MTU_MIN);
        assert!(old.is_some());
    }
    let mut to = addr(1);
    if moved {
        to = ([10, 9, 9, 9], 7400).into();
        b.at(ms(11021));
        b.learn(x, to);
        b.flush(x);
        assert_eq!(probes(&b, to), 1);
        b.out.clear();
        // `a` still sends from the old address, which brings `b` back to
        // it: the old route is as narrow by then.
        b.route_mtu(ms(11021), addr(1), MTU_MIN);
        assert!(sent(&mut b).is_empty());
    }
    b.route_mtu(ms(11022), to, MTU_MIN);
    for t in (11023..16000).step_by(20) {
        b.tick(ms(t));
        for (_, bytes) in sent(&mut b) {
            assert!(bytes.len() <= MTU_MIN);
            a.udp(ms(t), addr(3), &bytes);
        }
        if late && let Some((_, bytes)) = old.take() {
            let before = a.sync.run.as_ref().unwrap().queries;
            assert!(!a.sync.run.as_ref().unwrap().open.contains_key(&q));
            let drops = a.diag.get("drop.sync").copied();
            a.udp(ms(t), addr(3), &bytes);
            assert_eq!(a.diag.get("drop.sync").copied(), drops);
            assert_eq!(a.sync.run.as_ref().unwrap().queries, before);
        }
        step_at(&mut a, &mut b, ms(t));
        if a.sync.run.is_none() {
            break;
        }
    }
    assert_eq!(ends(&a), ["complete"]);
    assert_eq!(tag(&a, y), session);
    assert_eq!(hashes(&a), hashes(&b));
}

/// A member that never acknowledges makes the node keep at most
/// SYNC_UNACKED SYNC frames for it: neither OPENs that start the sync over,
/// DESCs and WANTs nor answers to this node's own queries grow the queue.
#[test]
fn a_member_that_never_acknowledges_is_bounded() {
    let (mut a, mallory, _) = trio();
    calm(&mut a);
    let mut liar = Liar { id: mallory, n: 0 };
    let kept = |a: &Node| a.net.peers[&mallory].syncing() + a.sync.wanted(mallory);
    for i in 0..100u32 {
        liar.send(&mut a, 10000, |n| {
            Msg::Sync(n, 0, Op::Open(0, [0; 16], false))
        });
        for k in 0..5u8 {
            let v = vec![vec![k + 1; 16], format!("t{i}").into_bytes()];
            let desc = Op::Desc(v.clone(), vec![]);
            liar.send(&mut a, 10000, |n| Msg::Sync(n, 0, desc));
            liar.send(&mut a, 10000, |n| Msg::Sync(n, 0, Op::Want(v, true)));
        }
        assert!(kept(&a) <= SYNC_UNACKED, "{}", kept(&a));
    }
    assert_eq!(kept(&a), SYNC_UNACKED);
    assert!(a.diag["drop.sync"] > 0);
    // As initiator: every answer names invented children to ask about.
    let (mut a, mallory, _) = trio();
    calm(&mut a);
    let mut liar = Liar { id: mallory, n: 0 };
    a.begin(mallory);
    let manifest = (a.db.signed.seq, a.db.signed.hash);
    let mut answered = 0;
    while let Some(run) = a.sync.run.as_ref()
        && let Some((&q, (query, _))) = run.open.iter().next()
    {
        let op = match query {
            Query::Open => Op::Root(manifest.0, manifest.1, false),
            Query::Desc(..) => {
                let authors = (1..=100u8).map(|i| (vec![i; 16], [i; 16])).collect();
                Op::Node(false, None, authors)
            }
            Query::Want(..) => Op::Done,
        };
        liar.send(&mut a, 10000, |n| Msg::Sync(n, q, op));
        answered += 1;
        assert!(a.net.peers[&mallory].syncing() <= SYNC_UNACKED);
        assert!(answered < 1000);
    }
    assert!(!a.sync.run.as_ref().unwrap().todo.is_empty());
    // An ACK lets the sync go on.
    a.flush(mallory);
    liar.ack(&mut a, 10001);
    assert!(!a.sync.run.as_ref().unwrap().open.is_empty());
}
/// Both roles at once: WANTs held open by records never acknowledged do not
/// hold back the own sync, and the total stays within twice the limit.
#[test]
fn open_wants_and_own_queries_are_bounded_together() {
    let (mut a, mallory, _) = trio();
    calm(&mut a);
    let own = a.db.own;
    for i in 0..100 {
        a.db.accept(version(1, 5000 + i, &format!("w{i}"), false), 11)
            .unwrap();
    }
    let mut liar = Liar { id: mallory, n: 0 };
    let manifest = (a.db.signed.seq, a.db.signed.hash);
    liar.send(&mut a, 10000, |n| {
        Msg::Sync(n, 0, Op::Open(manifest.0, manifest.1, true))
    });
    for i in 0..100 {
        let v = topic(&own, &format!("w{i}"));
        liar.send(&mut a, 10000, |n| Msg::Sync(n, 0, Op::Want(v, false)));
    }
    assert_eq!(a.sync.wanted(mallory), SYNC_UNACKED - 1);
    a.begin(mallory);
    for _ in 0..200 {
        let run = a.sync.run.as_ref().unwrap();
        let Some((&q, (query, _))) = run.open.iter().next() else {
            break;
        };
        let op = match query {
            Query::Open => Op::Root(manifest.0, manifest.1, false),
            Query::Desc(..) => {
                let authors = (100..=250u8).map(|i| (vec![i; 16], [i; 16])).collect();
                Op::Node(false, None, authors)
            }
            Query::Want(..) => Op::Done,
        };
        liar.send(&mut a, 10000, |n| Msg::Sync(n, q, op));
        let kept = a.net.peers[&mallory].syncing() + a.sync.wanted(mallory);
        assert!(kept < 2 * SYNC_UNACKED, "{kept}");
    }
    assert_eq!(a.net.peers[&mallory].syncing(), SYNC_UNACKED);
}
/// A query dropped at the limit keeps its ID free: once ACKs make room its
/// repeat is answered. A duplicate of a query taken before still gets its
/// ACK at the limit.
#[test]
fn a_query_refused_at_the_limit_is_answered_later() {
    let (mut a, mallory, _) = trio();
    calm(&mut a);
    let open = |n| Msg::Sync(n, 0, Op::Open(0, [0; 16], false));
    let last = SYNC_UNACKED as u32 + 1;
    for n in 1..last {
        a.message(mallory, open(n)).unwrap();
    }
    a.net.peers.get_mut(&mallory).unwrap().ack(10000, 8, true);
    assert_eq!(a.message(mallory, open(last)), Err(Reason::Sync));
    assert_eq!(a.message(mallory, open(1)), Ok(()));
    let p = a.net.peers.get_mut(&mallory).unwrap();
    assert_eq!(p.ack(10000, 8, true), Some(Msg::Ack(vec![(1, 1)], 8)));
    p.poll(10000, ROUTE);
    p.acknowledged(10001, &[(1, 1)], 8);
    assert_eq!(a.message(mallory, open(last)), Ok(()));
    assert_eq!(a.net.peers[&mallory].syncing(), SYNC_UNACKED);
}

/// While the first sync of a node runs, a member past its own first sync
/// gets a busy ROOT, also when the manifests were just made equal; one with
/// another manifest is answered, and so is everyone once that sync is over.
#[test]
fn a_first_sync_refuses_settled_members() {
    let (mut a, mallory, victim) = trio();
    calm(&mut a);
    let (serial, hash) = (a.db.signed.seq, a.db.signed.hash);
    let mut n = 0;
    let mut busy = |a: &mut Node, serial, first| {
        n += 1;
        a.sync.opened.clear();
        a.message(mallory, Msg::Sync(n, 0, Op::Open(serial, hash, first)))
            .unwrap();
        !a.sync.answers.contains_key(&mallory)
    };
    // No first sync yet and none running.
    assert!(!busy(&mut a, serial, false));
    a.begin(victim);
    // The session with the partner is not there yet.
    a.sync.run.as_mut().unwrap().opened = false;
    assert!(!busy(&mut a, serial, false));
    a.sync.run.as_mut().unwrap().opened = true;
    assert!(busy(&mut a, serial, false));
    assert!(!busy(&mut a, serial, true));
    assert!(!busy(&mut a, serial - 1, false));
    assert!(busy(&mut a, serial, false));
    // Later syncs refuse nobody.
    a.end(End::Complete);
    assert!(a.sync.first);
    a.begin(victim);
    assert!(!busy(&mut a, serial, false));
}
/// Two nodes in their first syncs with each other both complete.
#[test]
fn nodes_started_together_do_not_refuse_each_other() {
    let (mut a, mut b) = pair();
    linked(&mut a, &mut b);
    calm(&mut a);
    calm(&mut b);
    let (x, y) = (a.db.own, b.db.own);
    a.db.accept(version(1, 5000, "mine", false), 11).unwrap();
    b.db.accept(version(3, 5000, "yours", false), 11).unwrap();
    a.out.clear();
    b.out.clear();
    a.begin(y);
    b.begin(x);
    for t in (11000..13000).step_by(20) {
        exchange(&mut a, &mut b, t);
    }
    assert_eq!(ends(&a), ["complete"]);
    assert_eq!(ends(&b), ["complete"]);
    assert_eq!(hashes(&a), hashes(&b));
}
