//! Malicious members (PROTOCOL.md, Sync attacks): members with valid keys
//! that lie in tree descriptions, stall and flood syncs, replay old
//! records, fill their quotas, churn and overfill `_sub`, storm INITs and
//! send well-formed but wrong frames of every type. The honest members
//! still converge, push to their subscribers and install a revocation.
use rtsk_core::{consts::*, id::Id};
use rtsk_sim::{ALL, Action, Adversary, Link, Sim, manifest, root};
use std::collections::BTreeSet;

const PERIOD: u64 = 60_000;
fn bound(n: usize) -> u64 {
    (2 * (n as u64 - 1).div_ceil(2) + 1) * PERIOD
}
fn put(s: &mut Sim, i: usize, path: &str, value: &[u8]) -> Id {
    s.publish(i, i, path, value, None).unwrap();
    s.node(i).db.get(s.id(i), path).unwrap().hash
}
/// The records of node i that live more than TREE_MARGIN + CLOCK_SKEW past
/// `unix`: its tree recomputed at that common time, apart from records
/// near expiry (C3).
fn records(s: &Sim, i: usize, unix: u64) -> BTreeSet<Id> {
    (s.node(i).db.records.values())
        .filter(|r| r.expires > unix + TREE_MARGIN + CLOCK_SKEW)
        .map(|r| r.hash)
        .collect()
}
fn equal(s: &Sim, honest: &[usize]) -> bool {
    let unix = s.unix_ms(honest[0]) / 1000;
    let first = records(s, honest[0], unix);
    honest[1..].iter().all(|i| records(s, *i, unix) == first)
}
/// Honest nodes are `honest`, the others malicious from the start. Even
/// honest nodes subscribe to everything, odd ones to nothing, so what they
/// hold comes by sync. Returns the C1 counts, the time to converge after
/// the malicious writes stop and the time to install a revocation of the
/// last malicious node.
fn attack(
    n: usize,
    bad: &[usize],
    seed: u64,
    loss: f64,
    rounds: usize,
) -> (usize, usize, u64, u64) {
    let mut s = Sim::new(
        n,
        seed,
        Link {
            loss,
            ..Default::default()
        },
    );
    s.logging = false;
    let honest: Vec<usize> = (0..n).filter(|i| !bad.contains(i)).collect();
    for &a in bad {
        let b = if bad.len() == 1 {
            ALL.to_vec()
        } else {
            Adversary::seeded(seed ^ a as u64)
        };
        eprintln!("node {a}: {b:?}");
        s.corrupt(a, &b);
    }
    for i in (1..n).step_by(2).filter(|i| honest.contains(i)) {
        s.subscribe(i, &[]);
    }
    let end = s.now + bound(n);
    while !honest.iter().all(|i| s.node(*i).synced()) {
        assert!(s.now < end, "no first sync by {} ms", s.now);
        s.run(100);
    }
    s.run((SUB_START + 2000).saturating_sub(s.now));
    // C1 under attack: honest writes reach honest subscribers within 6 s.
    let mut sent = vec![];
    for round in 0..rounds {
        for &i in &honest {
            let h = put(&mut s, i, &format!("v/{round}"), &[i as u8; 128]);
            sent.push((s.now, h, i));
            s.run(10_000 / honest.len() as u64);
        }
    }
    s.run(10_000);
    let (mut late, mut count) = (0, 0);
    for (at, h, i) in &sent {
        for j in honest.iter().filter(|j| *j % 2 == 0 && *j != i) {
            count += 1;
            if s.obs
                .deliveries
                .get(&(*j, *h))
                .is_none_or(|t| t - at > 6000)
            {
                late += 1
            }
        }
    }
    // Convergence of the honest nodes once the malicious ones stop writing;
    // they go on lying, stalling, flooding and replaying.
    for &a in bad {
        s.adversary(a).unwrap().writes = false;
    }
    let start = s.now;
    while !equal(&s, &honest) {
        assert!(
            s.now < start + bound(n),
            "honest bases differ at {} ms",
            s.now
        );
        s.run(1000);
    }
    let converged = s.now - start;
    for &a in bad {
        eprintln!("node {a} did {:?}", s.adversary(a).unwrap().tally);
    }
    // C9: a revocation of the last malicious node, loaded on an honest
    // one, is installed at every honest node within 10 s.
    let last = *bad.last().unwrap();
    assert_eq!(last, n - 1);
    let mut m = manifest(n - 1);
    m.serial = 2;
    s.act(Action::Load(honest[0], m.sign(&root()).unwrap()));
    let start = s.now;
    while !honest.iter().all(|i| s.node(*i).db.manifest.serial == 2) {
        assert!(s.now < start + 10_000, "revocation not installed by 10 s");
        s.run(100);
    }
    (late, count, converged, s.now - start)
}

/// A small network with one malicious member doing everything, for every
/// test run.
#[test]
fn one_malicious_member_among_six() {
    let (late, count, converged, revoked) = attack(6, &[5], 2, 0.05, 30);
    eprintln!("6 nodes: {late}/{count} late, converged {converged} ms, revoked {revoked} ms");
    assert_eq!(late, 0);
}

#[test]
#[ignore]
fn one_malicious_member_among_thirty() {
    let (late, count, converged, revoked) = attack(30, &[29], 131, 0.05, 20);
    eprintln!(
        "1 of 30 malicious: C1 {late}/{count} late, converged {:.1} sync periods, revocation {revoked} ms",
        converged as f64 / PERIOD as f64
    );
    assert!(late * 1000 <= count);
}

#[test]
#[ignore]
fn four_malicious_members_among_thirty() {
    let (late, count, converged, revoked) = attack(30, &[3, 12, 20, 29], 137, 0.05, 20);
    eprintln!(
        "4 of 30 malicious: C1 {late}/{count} late, converged {:.1} sync periods, revocation {revoked} ms",
        converged as f64 / PERIOD as f64
    );
    assert!(late * 1000 <= count);
}
