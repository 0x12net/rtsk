use super::super::tests::*;
use super::*;

/// The paths of the records each member got in REC datagrams `n` sent,
/// `_node` aside. The members' sessions are those of [`trio`].
fn recs(n: &mut Node) -> BTreeMap<Id, Vec<String>> {
    let mut out: BTreeMap<Id, Vec<String>> = BTreeMap::new();
    for (to, b) in sent(n) {
        let h = Msg::head(&b, MTU_MAX).unwrap();
        if h.kind != REC {
            continue;
        }
        let peer = *(n.net.routes.iter())
            .find(|(_, l)| l.first() == Some(&to))
            .unwrap()
            .0;
        let k = n.net.keys.session(&peer, &[8; 16], &[7; 16]).unwrap().0;
        let Ok(Msg::Rec(_, list)) = Msg::open(&b, &h, Some(&k)) else {
            panic!("a REC")
        };
        let paths = list.iter().map(|r| Record::parse(r).unwrap().path);
        out.entry(peer)
            .or_default()
            .extend(paths.filter(|p| p != "_node"));
    }
    out.retain(|_, l| !l.is_empty());
    out
}
/// Member `m` acknowledges everything `n` sent it.
fn ack(n: &mut Node, m: Id, t: u64) {
    let b = Msg::Ack(vec![(1, 1000)], 64).to(n, m);
    let from = n.net.routes[&m][0];
    n.udp(ms(t), from, &b);
}
/// A `_sub` of the member with key `k`.
fn sub_of(k: u8, seq: u64, value: &str) -> Record {
    signed(k, seq, "_sub", value.as_bytes(), 100_000)
}
fn trio_by_interest() -> (Node, Id, Id) {
    let (mut n, m, v) = trio();
    n.everyone = false;
    n.tick(ms(10000));
    ack(&mut n, m, 10000);
    ack(&mut n, v, 10000);
    sent(&mut n);
    (n, m, v)
}
fn put(n: &mut Node, t: u64, path: &str) {
    n.publish(ms(t), n.db.own, path, b"1", &[], true, None)
        .unwrap()
}
fn paths(l: &[&str]) -> Vec<String> {
    l.iter().map(|p| p.to_string()).collect()
}

/// `_sub` filters and the implied one decide; `_node` and `_sub` go to
/// every member, a request `_to/<B>/...` to B without any `_sub`.
#[test]
fn what_is_pushed_to_whom() {
    let (mut n, m, v) = trio_by_interest();
    let own = n.db.own;
    let r = |path: &str| signed(1, 5, path, b"1", 100_000);
    for p in ["_node", "_sub"] {
        assert!(n.pushed(m, &r(p)) && n.pushed(v, &r(p)), "{p}");
    }
    let to_v = r(&format!("_to/{}/cmd", hex(&v)));
    assert!(n.pushed(v, &to_v) && !n.pushed(m, &to_v));
    assert!(!n.pushed(m, &r("x")) && !n.pushed(v, &r("x")));
    n.ingest(&sub_of(3, 1, &format!(r#"["+/x/#","{}/y"]"#, hex(&own))).raw)
        .unwrap();
    assert!(n.pushed(m, &r("x")) && n.pushed(m, &r("x/1")) && n.pushed(m, &r("y")));
    assert!(!n.pushed(m, &r("z")) && !n.pushed(v, &r("x")));
    assert!(!n.pushed(m, &to_v));
}
/// A write goes to the subscribers only; a member without a matching
/// `_sub` gets nothing.
#[test]
fn only_subscribers_get_a_write() {
    let (mut n, m, v) = trio_by_interest();
    n.ingest(&sub_of(3, 1, r#"["+/x/#"]"#).raw).unwrap();
    assert_eq!(recs(&mut n), BTreeMap::new());
    put(&mut n, 11000, "x/1");
    put(&mut n, 11000, "y");
    let got = recs(&mut n);
    assert_eq!(got.get(&m), Some(&paths(&["x/1"])));
    assert!(!got.contains_key(&v));
    // `_sub` and `_node` go to everyone.
    n.subscriptions(ms(11000), ["+/q".to_string()]);
    n.tick(ms(25000));
    let got: Vec<_> = sent(&mut n)
        .into_iter()
        .filter(|(_, b)| b[1] == REC)
        .map(|(to, _)| to)
        .collect();
    assert!(got.contains(&addr(3)) && got.contains(&addr(4)), "{got:?}");
}
/// A request reaches its target by the implied filter; a plain write does
/// not reach a member without `_sub`.
#[test]
fn a_request_needs_no_subscription() {
    let (mut a, mut b) = p4_pair();
    a.everyone = false;
    b.everyone = false;
    a.publish(ms(17000), b.db.own, "cmd", b"go", &[], true, None)
        .unwrap();
    put(&mut a, 17000, "plain");
    pump_pushes(&mut a, &mut b, 17000);
    let path = format!("_to/{}/cmd", hex(&b.db.own));
    assert_eq!(b.db.get(a.db.own, &path).unwrap().value(), b"go");
    assert!(b.db.get(a.db.own, "plain").is_none());
}
/// A `_sub` that gains filters gets the own records only they match, at
/// most once per sync period; expired records stay behind.
#[test]
fn catch_up_on_new_filters() {
    let (mut n, m, v) = trio_by_interest();
    for p in ["x/1", "y/1", "z"] {
        put(&mut n, 10000, p);
    }
    n.publish(ms(10000), n.db.own, "y/short", b"1", &[], true, Some(30))
        .unwrap();
    assert_eq!(recs(&mut n), BTreeMap::new());
    n.ingest(&sub_of(3, 1, r#"["+/x/#"]"#).raw).unwrap();
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["x/1"]))]));
    ack(&mut n, m, 11000);
    // Within the sync period: nothing yet, then the records only the
    // filters added since the last catch-up match.
    n.ingest(&sub_of(3, 2, r#"["+/x/#","+/y/#"]"#).raw).unwrap();
    n.tick(ms(12000));
    assert_eq!(recs(&mut n), BTreeMap::new());
    let period = n.db.manifest.sync_period() * 1000;
    n.tick(ms(10000 + period - 20));
    assert_eq!(recs(&mut n), BTreeMap::new());
    ack(&mut n, m, 10000 + period);
    n.tick(ms(10000 + period));
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["y/1"]))]));
    ack(&mut n, m, 10000 + period);
    // A `_sub` of the other member is caught up on its own.
    n.ingest(&sub_of(4, 1, r##"["#"]"##).raw).unwrap();
    assert_eq!(
        recs(&mut n),
        BTreeMap::from([(v, paths(&["x/1", "y/1", "z"]))])
    );
    ack(&mut n, v, 10000 + period);
    // A narrower `_sub` sends nothing.
    n.tick(ms(10000 + 3 * period));
    n.ingest(&sub_of(3, 3, r#"["+/y/#"]"#).raw).unwrap();
    assert_eq!(recs(&mut n), BTreeMap::new());
}
/// At down the node remembers the lowest unacknowledged push less one, or
/// the highest own sequence: after it, the own records written above go
/// to the member if they are pushed to it, expired ones aside. A manifest
/// that removes the member clears it.
#[test]
fn down_catch_up_and_removal() {
    let (mut n, m, v) = trio_by_interest();
    n.ingest(&sub_of(3, 1, r##"["#"]"##).raw).unwrap();
    n.ingest(&sub_of(4, 1, r#"["+/v/#"]"#).raw).unwrap();
    put(&mut n, 11000, "early");
    ack(&mut n, m, 11000);
    put(&mut n, 11000, "unacked");
    put(&mut n, 11000, "v/held");
    recs(&mut n);
    for a in [m, v] {
        n.net.peers.get_mut(&a).unwrap().lose();
        n.push_down(a);
    }
    let unacked = n.db.get(n.db.own, "unacked").unwrap().seq;
    assert_eq!(n.push.down[&m], unacked - 1);
    assert_eq!(
        n.push.down[&v],
        n.db.get(n.db.own, "v/held").unwrap().seq - 1
    );
    put(&mut n, 12000, "during");
    put(&mut n, 12000, "v/during");
    n.publish(ms(12000), n.db.own, "short", b"1", &[], true, Some(5))
        .unwrap();
    assert_eq!(recs(&mut n), BTreeMap::new());
    n.at(ms(20000));
    for a in [m, v] {
        n.net.peers.get_mut(&a).unwrap().renew();
        n.push_up(a);
        n.flush(a);
    }
    let got = recs(&mut n);
    assert_eq!(got[&m], paths(&["unacked", "v/held", "during", "v/during"]));
    assert_eq!(got[&v], paths(&["v/held", "v/during"]));
    assert!(n.push.down.is_empty());
    // Without unacknowledged pushes: the highest own sequence held.
    ack(&mut n, v, 20000);
    n.net.peers.get_mut(&v).unwrap().lose();
    n.push_down(v);
    let high = *n.db.index[&n.db.own].last_key_value().unwrap().0;
    assert_eq!(n.push.down[&v], high);
    n.push.last.insert(v, (Some(0), Arc::from([])));
    n.push.due.insert(v, 0);
    let (removal, _) = without_b(&n, 2);
    n.load(ms(21000), &removal).unwrap();
    assert!(n.push.down.is_empty() && !n.push.last.contains_key(&v));
    assert!(n.push.due.is_empty() && n.push.last.contains_key(&m));
}
/// A subscriber `b` silent long enough that pushes queue behind a full
/// window is marked down by `a`, which writes `d/0` to `d/24`, the last
/// five while `b` is down. With `deliver` the first pushes reach `b`;
/// what `b` sends is held back and returned.
fn subscriber_down(deliver: bool) -> (Node, Node, Vec<Vec<u8>>) {
    let (mut a, mut b) = pair();
    a.everyone = false;
    b.everyone = false;
    // Started earlier: `_sub` is written from 15 s on.
    b.start -= 5000;
    b.subscriptions(ms(10000), ["+/d/#".to_string()]);
    pump(&mut a, &mut b, 10000);
    pump(&mut a, &mut b, 15000);
    assert!(a.subscribed(b.db.own, a.db.own, "d/0"));
    for i in 0..20 {
        put(&mut a, 16000, &format!("d/{i}"));
    }
    let mut late = false;
    let mut held = vec![];
    for t in (16000..46000).step_by(20) {
        a.tick(ms(t));
        for (_, d) in sent(&mut a) {
            if deliver {
                b.udp(ms(t), addr(1), &d)
            }
        }
        b.tick(ms(t));
        held.extend(sent(&mut b).into_iter().map(|(_, d)| d));
        if !late && a.net.peers[&b.db.own].down {
            for i in 20..25 {
                put(&mut a, t, &format!("d/{i}"));
            }
            late = true
        }
    }
    assert!(late, "marked down");
    (a, b, held)
}
fn all_arrived(a: &Node, b: &Node) {
    for i in 0..25 {
        assert!(b.db.get(a.db.own, &format!("d/{i}")).is_some(), "d/{i}");
    }
}
/// Every write missed while down arrives once contact is restored, by push
/// alone, and once: the pushes the down member got before are still in
/// flight, and the ACK that restores contact acknowledges them, so the
/// down catch-up does not send them again under new IDs.
#[test]
fn every_write_missed_while_down_arrives() {
    let (mut a, mut b, held) = subscriber_down(true);
    assert!(b.db.get(a.db.own, "d/0").is_some());
    assert!(b.db.get(a.db.own, "d/20").is_none());
    let first = held.iter().find(|d| d[1] == ACK).unwrap();
    a.udp(ms(46000), addr(3), first);
    assert!(!a.net.peers[&b.db.own].down);
    for k in 0..10 {
        pump_pushes(&mut a, &mut b, 46000 + k * 400);
    }
    all_arrived(&a, &b);
    // A second copy of a record under a new ID would be `dup`.
    assert_eq!(b.diag.get("drop.dup"), None);
}
/// Contact restored through a new session (a handshake `b` starts) after
/// a down state also delivers every write missed.
#[test]
fn a_new_session_after_down_catches_up() {
    let (mut a, mut b, _) = subscriber_down(false);
    let own = a.db.own;
    let switched = a.net.links[&b.db.own].switched;
    b.net.links.get_mut(&own).unwrap().series = None;
    b.connect(own);
    for k in 0..10 {
        pump_pushes(&mut a, &mut b, 46000 + k * 400);
    }
    assert!(a.net.links[&b.db.own].switched > switched);
    assert!(!a.net.peers[&b.db.own].down);
    all_arrived(&a, &b);
}
/// A `_sub` stored while its member is down is caught up once contact is
/// restored: the records it matches, written before, arrive.
#[test]
fn interest_while_down_waits_for_contact() {
    let (mut n, m, _) = trio_by_interest();
    put(&mut n, 11000, "x/1");
    put(&mut n, 11000, "x/2");
    assert_eq!(recs(&mut n), BTreeMap::new());
    n.net.peers.get_mut(&m).unwrap().lose();
    n.push_down(m);
    n.ingest(&sub_of(3, 1, r#"["+/x/#"]"#).raw).unwrap();
    assert_eq!(recs(&mut n), BTreeMap::new());
    assert!(!n.push.last.contains_key(&m));
    ack(&mut n, m, 12000);
    n.tick(ms(12000));
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["x/1", "x/2"]))]));
}
/// The same for a member without an address.
#[test]
fn interest_without_address_waits() {
    let (mut n, m, _) = trio_by_interest();
    put(&mut n, 11000, "x/1");
    let route = n.net.routes.insert(m, vec![]).unwrap();
    n.ingest(&sub_of(3, 1, r#"["+/x/#"]"#).raw).unwrap();
    n.tick(ms(11000));
    assert!(!n.push.last.contains_key(&m));
    n.net.routes.insert(m, route);
    assert_eq!(recs(&mut n), BTreeMap::new());
    n.tick(ms(11100));
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["x/1"]))]));
}
/// A deferred interest catch-up stops at the highest own sequence held
/// when it was deferred: later writes went by push already.
#[test]
fn a_deferred_catch_up_skips_live_pushes() {
    let (mut n, m, _) = trio_by_interest();
    put(&mut n, 10000, "x/1");
    put(&mut n, 10000, "y/1");
    n.ingest(&sub_of(3, 1, r#"["+/x/#"]"#).raw).unwrap();
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["x/1"]))]));
    ack(&mut n, m, 10000);
    n.ingest(&sub_of(3, 2, r#"["+/x/#","+/y/#"]"#).raw).unwrap();
    put(&mut n, 12000, "y/2");
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["y/2"]))]));
    ack(&mut n, m, 12000);
    let period = n.db.manifest.sync_period() * 1000;
    n.tick(ms(10000 + period));
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["y/1"]))]));
}
/// A datagram the receive window refuses does not restore contact: the
/// next one the window takes does, with the down catch-up.
#[test]
fn a_refused_datagram_leaves_the_member_down() {
    let (mut n, m, _) = trio_by_interest();
    n.ingest(&sub_of(3, 1, r##"["#"]"##).raw).unwrap();
    recs(&mut n);
    ack(&mut n, m, 11000);
    n.net.peers.get_mut(&m).unwrap().lose();
    n.push_down(m);
    put(&mut n, 12000, "during");
    let z = signed(3, 50, "z", b"1", 100_000).raw.to_vec();
    let far = Msg::Rec(100_000, vec![z]).to(&n, m);
    n.udp(ms(13000), addr(3), &far);
    assert_eq!(n.diag.get("drop.window"), Some(&1));
    assert!(n.net.peers[&m].down);
    ack(&mut n, m, 13000);
    assert!(!n.net.peers[&m].down);
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["during"]))]));
}
/// A manifest the host loads goes to every member; a received one is not
/// forwarded.
#[test]
fn only_a_loaded_manifest_is_pushed() {
    let (mut n, m, v) = trio_by_interest();
    let next = |n: &Node, serial| {
        let mut x = n.db.manifest.clone();
        x.serial = serial;
        x.sign(&key(2)).unwrap()
    };
    let serial = n.db.manifest.serial;
    let received = next(&n, serial + 1);
    n.ingest(&received).unwrap();
    assert_eq!(n.db.manifest.serial, serial + 1);
    // The manifest may go in fragments: whether it is queued or in flight.
    let held = |n: &Node, a: Id| n.net.peers[&a].holds(&n.db.signed.hash);
    n.tick(ms(11000));
    assert!(!held(&n, m) && !held(&n, v));
    let loaded = next(&n, serial + 2);
    n.load(ms(12000), &loaded).unwrap();
    assert_eq!(n.db.manifest.serial, serial + 2);
    assert!(held(&n, m) && held(&n, v));
}
/// A member a manifest added: its first `_sub` is caught up only on own
/// records written since, the base comes by its first sync.
#[test]
fn a_new_member_is_caught_up_on_later_writes_only() {
    let (mut n, m, v) = trio_by_interest();
    put(&mut n, 10000, "x/1");
    let own = n.db.own;
    n.push.last.remove(&m);
    n.push_added(&BTreeSet::from([own, v]));
    put(&mut n, 10100, "x/2");
    assert_eq!(recs(&mut n), BTreeMap::new());
    n.ingest(&sub_of(3, 1, r#"["+/x/#"]"#).raw).unwrap();
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["x/2"]))]));
}
/// A `_sub` restored from the snapshot is the value of the last catch-up:
/// the next change is caught up at once on what only it adds, older own
/// records included.
#[test]
fn a_restored_sub_seeds_the_catch_up() {
    let (mut n, m, _) = trio_by_interest();
    put(&mut n, 10000, "x/1");
    put(&mut n, 10000, "y/1");
    n.ingest(&sub_of(3, 1, r#"["+/x/#"]"#).raw).unwrap();
    sent(&mut n);
    // As at a start from a snapshot taken now.
    n.push.last.clear();
    n.push.start = n.own_high();
    n.sub_restored();
    assert_eq!(n.push.last[&m].0, None);
    n.ingest(&sub_of(3, 2, r#"["+/x/#","+/y/#"]"#).raw).unwrap();
    assert_eq!(recs(&mut n), BTreeMap::from([(m, paths(&["y/1"]))]));
}
/// A node without its seq file catches nobody up on the own records that
/// came back by sync, neither while it waits nor after it goes on.
#[test]
fn a_node_without_its_seq_file_resends_nothing() {
    let (mut n, _, _) = trio_by_interest();
    put(&mut n, 10000, "x/1");
    n.push.last.clear();
    n.push.start = 0;
    n.lost = true;
    n.ingest(&sub_of(3, 1, r#"["+/x/#"]"#).raw).unwrap();
    assert_eq!(recs(&mut n), BTreeMap::new());
    n.push.last.clear();
    n.settle();
    n.ingest(&sub_of(3, 2, r#"["+/x/#"]"#).raw).unwrap();
    assert_eq!(recs(&mut n), BTreeMap::new());
}
