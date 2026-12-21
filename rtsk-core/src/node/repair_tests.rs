//! Repair: SUM, SUMFULL, WANT and DONE, and the startup window.
use super::*;
use crate::{
    manifest::Member,
    node::{Command, Config, tests::*},
};
#[test]
fn pages_and_stream_ceiling() {
    let (mut a, b) = pair();
    let peer = b.db.own;
    session(&mut a, peer);
    let first = Msg::Full(0, 2, vec![(peer, 99)]).to(&a, peer);
    a.udp(ms(10100), addr(3), &first);
    let id = a.repair.wants.keys().next().unwrap().1;
    assert_eq!(a.done(peer, id, peer, 0, u64::MAX), Err(Reason::Unverified));
    assert_eq!(a.db.mark(peer), 0);
    for page in [1, 0, 1] {
        a.udp(ms(10200), addr(3), &Msg::Full(page, 2, vec![]).to(&a, peer))
    }
    assert!(a.repair.offers[&peer].is_empty())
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
    a.publish(ms(11_000), own, "survives", b"sent", &[], true, None)
        .unwrap();
    let survives = a.db.get(own, "survives").unwrap().clone();
    b.db.accept(survives.clone(), 11).unwrap();
    assert!(b.db.mark(own) < survives.seq);
    let mut cfg = a.cfg;
    cfg.seed[0] += 1;
    let mut a = Node::start(cfg, &a.db.signed.raw, &snapshot, 12_000, ms(12_000)).unwrap();
    a.reserved(ms(12_000), 13_024);
    pump(&mut a, &mut b, 12_000);
    // The startup WANT carries records above the peer's mark, and the
    // window closes once the only peer has answered (D-12).
    assert_eq!(
        a.db.get(own, "survives").map(|r| r.value()),
        Some(b"sent".as_slice())
    );
    assert!(a.repair.settled);
    b.summaries();
    pump(&mut a, &mut b, 13_000);
    assert_eq!(a.db.mark(own), b.db.mark(own));
}
#[test]
fn a_startup_done_does_not_raise_the_own_mark() {
    let (mut a, mallory, _) = starting_trio();
    let own = a.db.own;
    a.tick(ms(10_001));
    let w0 = a.db.mark(own);
    let id = a
        .repair
        .wants
        .iter()
        .find(|(_, w)| w.peer == mallory)
        .expect("startup WANT to mallory")
        .0
        .1;
    let top = a.verified(own);
    assert!(top > w0);
    a.udp(
        ms(10_100),
        addr(3),
        &Msg::Done(1, id, own, w0, top).to(&a, mallory),
    );
    assert_eq!(a.db.mark(own), w0);
    assert!(!a.repair.settled);
    a.tick(ms(10_000 + START_WAIT));
    assert!(a.repair.settled);
    assert_eq!(a.db.mark(own), top);
}
#[test]
fn a_failed_startup_want_is_not_repeated() {
    let (mut a, mallory, _) = starting_trio();
    let own = a.db.own;
    a.tick(ms(10_001));
    let id = a
        .repair
        .wants
        .iter()
        .find(|(_, w)| w.peer == mallory)
        .unwrap()
        .0
        .1;
    let from = a.repair.wants[&(mallory, id)].from;
    a.udp(
        ms(10_100),
        addr(3),
        &Msg::Done(1, id, own, from, u64::MAX - 1).to(&a, mallory),
    );
    assert_eq!(a.diag["drop.unverified"], 1);
    for t in [10_200, 10_300] {
        a.tick(ms(t));
    }
    assert!(!a.repair.wants.values().any(|w| w.peer == mallory));
}
#[test]
fn a_bad_record_cannot_end_another_peers_stream() {
    let (mut a, mallory, victim) = starting_trio();
    a.tick(ms(10_001));
    let id = a
        .repair
        .wants
        .iter()
        .find(|(_, w)| w.peer == victim)
        .unwrap()
        .0
        .1;
    a.udp(
        ms(10_100),
        addr(3),
        &Msg::Rec(1, id, vec![vec![0; 114]]).to(&a, mallory),
    );
    assert!(a.diag.keys().any(|k| k.starts_with("drop.")));
    assert_eq!(
        a.repair.wants.get(&(victim, id)).map(|w| w.peer),
        Some(victim)
    );
}
#[test]
fn an_own_want_from_the_top_is_ignored() {
    let (mut a, mallory, _) = trio();
    a.udp(
        ms(10_100),
        addr(3),
        &Msg::Want(1, mallory, u64::MAX).to(&a, mallory),
    );
    a.tick(ms(10_200));
    assert!(!a.out.iter().any(|c| matches!(c, Command::SendUdp(_, b)
        if b[1] == 7)));
}
#[test]
fn startup_writes_do_not_chain_until_the_window_closes() {
    let (mut a, _) = starting_pair();
    let own = a.db.own;
    let mark = a.db.mark(own);
    a.publish(ms(11_000), own, "x", b"v", &[], true, None)
        .unwrap();
    let r = a.db.get(own, "x").unwrap().clone();
    assert_eq!(r.prev, r.seq - 1);
    assert_eq!(a.db.mark(own), mark);
    // The silent peer never answers the startup WANT: the window closes on
    // time and the own mark covers the own records.
    a.tick(ms(10_000 + START_WAIT - 1));
    assert!(!a.repair.settled);
    a.tick(ms(10_000 + START_WAIT));
    assert!(a.repair.settled);
    assert_eq!(a.db.mark(own), r.seq);
    a.publish(ms(16_000), own, "y", b"v", &[], true, None)
        .unwrap();
    assert_eq!(a.db.get(own, "y").unwrap().prev, r.seq);
    assert_eq!(a.db.mark(own), r.seq + 1);
}
#[test]
fn done_cannot_raise_a_mark_without_signed_records() {
    let (mut a, mallory, victim) = trio();
    let huge = 1u64 << 60;
    a.udp(
        ms(10100),
        addr(3),
        &Msg::Full(0, 1, vec![(victim, huge)]).to(&a, mallory),
    );
    let id = a.repair.wants.keys().next().unwrap().1;
    a.udp(
        ms(10200),
        addr(3),
        &Msg::Done(1, id, victim, 0, huge).to(&a, mallory),
    );
    assert_eq!(a.db.mark(victim), 0);
    assert_eq!(a.diag["drop.unverified"], 1);
    let path = format!("_to/{}/cmd", hex(&a.db.own));
    let r = signed(4, 5, 0, &path, b"on", 100);
    a.udp(
        ms(10500),
        addr(4),
        &Msg::Rec(1, 0, vec![r.raw.to_vec()]).to(&a, victim),
    );
    assert!(a.db.get(victim, &path).is_some());
}
#[test]
fn a_stream_never_deletes_records() {
    let (mut a, mallory, victim) = trio();
    for (seq, path) in [(1, "x"), (2, "y")] {
        let r = signed(4, seq, seq - 1, path, b"v", 100);
        a.udp(
            ms(10000 + seq),
            addr(4),
            &Msg::Rec(seq as u32, 0, vec![r.raw.to_vec()]).to(&a, victim),
        );
    }
    assert_eq!(a.db.mark(victim), 2);
    assert!(a.status_of(victim).is_none());
    a.udp(
        ms(10100),
        addr(3),
        &Msg::Full(0, 1, vec![(victim, 4)]).to(&a, mallory),
    );
    let id = a.repair.wants.keys().next().unwrap().1;
    assert_eq!(a.repair.wants[&(mallory, id)].from, 2);
    a.udp(
        ms(10200),
        addr(3),
        &Msg::Done(1, id, victim, 2, 2).to(&a, mallory),
    );
    assert!(!a.repair.wants.contains_key(&(mallory, id)));
    assert!(!a.diag.keys().any(|k| k.starts_with("drop")));
    assert!(a.db.get(victim, "x").is_some());
    assert!(a.db.get(victim, "y").is_some());
}
#[test]
fn done_cannot_raise_a_root_mark_past_the_manifest() {
    let (mut a, mallory, victim) = trio();
    let root = a.db.signed.author;
    a.udp(
        ms(10100),
        addr(3),
        &Msg::Full(0, 1, vec![(root, 1 << 60)]).to(&a, mallory),
    );
    let id = a.repair.wants.keys().next().unwrap().1;
    let from = a.repair.wants[&(mallory, id)].from;
    a.udp(
        ms(10200),
        addr(3),
        &Msg::Done(1, id, root, from, 1 << 60).to(&a, mallory),
    );
    assert_eq!(a.db.mark(root), 1);
    a.udp(
        ms(10300),
        addr(4),
        &Msg::Full(0, 1, vec![(root, 2)]).to(&a, victim),
    );
    assert!(
        a.repair
            .wants
            .values()
            .any(|w| w.author == root && w.peer == victim)
    );
}
#[test]
fn done_over_superseded_records_reaches_the_streamed_sequence() {
    let (mut a, mallory, victim) = trio();
    a.udp(
        ms(10100),
        addr(3),
        &Msg::Full(0, 1, vec![(victim, 3)]).to(&a, mallory),
    );
    let id = a.repair.wants.keys().next().unwrap().1;
    let r = signed(4, 3, 2, "x", b"v", 100);
    a.udp(
        ms(10200),
        addr(3),
        &Msg::Rec(1, id, vec![r.raw.to_vec()]).to(&a, mallory),
    );
    a.udp(
        ms(10300),
        addr(3),
        &Msg::Done(2, id, victim, 0, 3).to(&a, mallory),
    );
    assert_eq!(a.db.mark(victim), 3);
}
#[test]
fn an_expired_streamed_record_raises_the_done_bound() {
    let (mut a, mallory, victim) = trio();
    a.udp(
        ms(10100),
        addr(3),
        &Msg::Full(0, 1, vec![(victim, 4)]).to(&a, mallory),
    );
    let id = a.repair.wants.keys().next().unwrap().1;
    let r = signed(4, 4, 3, "x", b"v", 5);
    a.udp(
        ms(10200),
        addr(3),
        &Msg::Rec(1, id, vec![r.raw.to_vec()]).to(&a, mallory),
    );
    assert!(a.db.get(victim, "x").is_none());
    a.udp(
        ms(10300),
        addr(3),
        &Msg::Done(2, id, victim, 0, 4).to(&a, mallory),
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
            seed: [1; 32],
            addrs: vec![addr(1)],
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
    a.reserved(ms(10000), 11024);
    a.start -= START_WAIT;
    a.settle();
    let peer = m.nodes[1].id();
    session(&mut a, peer);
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
        a.udp(ms(10100 + round * 1000), addr(3), &full(&a, round));
        let stuck: Vec<_> = a
            .repair
            .wants
            .iter()
            .filter(|(_, w)| w.author != good)
            .map(|(id, w)| (id.1, w.author))
            .collect();
        for (id, author) in stuck {
            a.udp(
                ms(10200 + round * 1000),
                addr(3),
                &Msg::Done(n, id, author, 0, 7).to(&a, peer),
            );
            n += 1;
        }
        if a.repair.wants.values().any(|w| w.author == good) {
            break;
        }
    }
    let id = a
        .repair
        .wants
        .iter()
        .find(|(_, w)| w.author == good)
        .expect("the repairable author gets a stream")
        .0
        .1;
    let r = signed(k, 7, 6, "x", b"v", 100);
    a.udp(
        ms(13000),
        addr(3),
        &Msg::Rec(n, id, vec![r.raw.to_vec()]).to(&a, peer),
    );
    a.udp(
        ms(13001),
        addr(3),
        &Msg::Done(n + 1, id, good, 0, 7).to(&a, peer),
    );
    assert_eq!(a.db.mark(good), 7);
}
fn a_full(a: &Node, _round: u64, peer: Id, offer: &[(Id, u64)]) -> Vec<u8> {
    Msg::Full(0, 1, offer.to_vec()).to(a, peer)
}
#[test]
fn want_prefers_a_measured_peer() {
    // Both peers offer the same mark of the author "mallory". The peer
    // "victim" has never been measured, so the measured author answers.
    let (mut a, measured, fresh) = trio();
    a.udp(ms(10000), addr(3), &Msg::Sum([0; 16]).to(&a, measured));
    a.net.peers.get_mut(&measured).unwrap().srtt = 500;
    a.udp(ms(10100), addr(4), &Msg::Sum([0; 16]).to(&a, fresh));
    a.repair
        .offers
        .entry(fresh)
        .or_default()
        .insert(measured, 3);
    a.udp(
        ms(10200),
        addr(3),
        &Msg::Full(0, 1, vec![(measured, 3)]).to(&a, measured),
    );
    let w = a
        .repair
        .wants
        .values()
        .find(|w| w.author == measured)
        .unwrap();
    assert_eq!(w.peer, measured);
}
#[test]
fn an_unanswered_want_moves_to_another_peer() {
    let (mut a, measured, other) = trio();
    // Both peers offer the mark of "other"; "measured" wins and stays silent.
    a.udp(ms(10000), addr(3), &Msg::Sum([0; 16]).to(&a, measured));
    a.net.peers.get_mut(&measured).unwrap().srtt = 5;
    a.udp(ms(10000), addr(4), &Msg::Sum([0; 16]).to(&a, other));
    a.net.peers.get_mut(&other).unwrap().srtt = 50;
    let offer = vec![(other, 3)];
    a.udp(
        ms(10100),
        addr(3),
        &Msg::Full(0, 1, offer.clone()).to(&a, measured),
    );
    let w = a.repair.wants.values().find(|w| w.author == other).unwrap();
    assert_eq!(w.peer, measured);
    a.udp(
        ms(10200),
        addr(4),
        &Msg::Full(0, 1, vec![(other, 3)]).to(&a, other),
    );
    a.tick(ms(10100 + WANT_TIMEOUT));
    a.udp(
        ms(10200 + WANT_TIMEOUT),
        addr(3),
        &Msg::Full(0, 1, offer).to(&a, measured),
    );
    let w = a.repair.wants.values().find(|w| w.author == other).unwrap();
    assert_eq!(w.peer, other);
}
#[test]
fn restart_in_the_middle_of_a_repair_stream() {
    let (mut a, mut b) = pair();
    pump(&mut a, &mut b, 10000);
    let own = a.db.own;
    // A writes while B hears nothing.
    for i in 0..200 {
        a.reserved(ms(10500), a.db.next + 1024);
        a.publish(ms(10500), own, &format!("r{i}"), &[1; 200], &[], true, None)
            .unwrap();
    }
    a.net.peers.clear();
    a.out.clear();
    // B asks for them and gets part of the stream.
    b.summaries();
    let mut t = 10600;
    while !b.repair.wants.values().any(|w| w.author == own) || b.db.records.len() < 20 {
        step(&mut b, &mut a, t);
        step(&mut a, &mut b, t);
        t += 20;
        assert!(t < 15000);
    }
    assert!(b.db.mark(own) < a.db.mark(own));
    // A restarts; the stream's datagrams in flight are of the old session.
    let mut a = restart_from(&a, &a.snapshot(), 9, t);
    a.start -= START_WAIT;
    for k in 0..20 {
        pump(&mut a, &mut b, t + k * 400);
    }
    assert_eq!(b.db.mark(own), a.db.mark(own));
    assert!((0..200).all(|i| b.db.get(own, &format!("r{i}")).is_some()));
}
