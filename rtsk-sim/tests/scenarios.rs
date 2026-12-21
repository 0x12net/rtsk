//! Deterministic scenarios. All deadlines are in simulated milliseconds.
use rtsk_core::{
    consts::*,
    id::{Id, hex, id},
    manifest::Rule,
    record::{Reason, Record, Write},
};
use rtsk_sim::{Action, Link, Sim, key, manifest, root};

fn link(loss: f64) -> Link {
    Link {
        loss,
        ..Default::default()
    }
}
fn put(sim: &mut Sim, i: usize, path: &str, value: &[u8]) -> Id {
    sim.publish(i, i, path, value, None).unwrap();
    sim.node(i).db.get(sim.id(i), path).unwrap().hash
}
fn converge(sim: &mut Sim) {
    for _ in 0..2 * SUM_PERIOD / 100 {
        sim.run(100);
        if sim.converged() {
            return;
        }
    }
    panic!("summaries diverged at {} ms", sim.now)
}

#[test]
fn deterministic() {
    fn run() -> String {
        let mut s = Sim::new(
            3,
            41,
            Link {
                duplicate: 0.2,
                ..link(0.1)
            },
        );
        s.run(300);
        let h = put(&mut s, 1, "sample", &[7; 4000]);
        s.run(6000);
        assert!(s.obs.deliveries.contains_key(&(2, h)));
        s.obs.json_lines()
    }
    let log = run();
    assert!(!log.is_empty());
    assert_eq!(log, run());
}

#[test]
fn c8_unknown_source() {
    let mut s = Sim::new(3, 2, link(0.));
    s.run(500);
    let snapshot = s.node(1).snapshot();
    let r = Record::sign(
        &key(2),
        s.node(2).db.next,
        s.node(2).db.mark(s.id(2)),
        Write {
            path: "must-not-appear",
            value: b"new",
            props: &[],
            flags: 2,
            expires: s.unix_ms(1) / 1000 + APP_TTL,
        },
    )
    .unwrap();
    let msg = rtsk_core::wire::Msg::Rec(1, 0, vec![r.raw.to_vec()]);
    // Pair keys that are not node 2's key for node 1: node 0's for node 1,
    // node 2's for node 0, and none.
    let pair = |a: usize, b: usize| {
        let s = rtsk_core::pair::shared(&key(a), &key(b).verifying_key()).unwrap();
        let id = |i| id(key(i).verifying_key().as_bytes());
        rtsk_core::pair::key(&s, id(a), id(b))
    };
    for (source, sender, k) in [
        (s.addr(2), s.id(2), pair(0, 1)),
        (s.addr(0), s.id(2), pair(2, 0)),
        (([10, 0, 0, 128], 7400).into(), s.id(2), [0; 32]),
        (s.addr(2), [42; 16], pair(2, 1)),
    ] {
        s.udp(1, source, &msg.encode(sender, [0xff; 4], 1, &k));
    }
    assert_eq!(s.node(1).snapshot(), snapshot);
}

#[test]
#[ignore]
fn c1_c2_pilot() {
    for (loss, burst) in [(0., 1.), (0.05, 1.), (0.1, 1.), (0.05, 3.)] {
        let mut s = Sim::new(
            30,
            43,
            Link {
                burst,
                ..link(loss)
            },
        );
        s.logging = false;
        s.run(5000);
        let mut sent = vec![];
        let rounds = if loss == 0.05 && burst == 1. { 40 } else { 10 };
        for round in 0..rounds {
            for i in 0..30 {
                let h = put(&mut s, i, &format!("v/{round}"), &[i as u8; 128]);
                sent.push((s.now, h, i));
                s.run(if i % 3 == 2 { 334 } else { 333 });
            }
        }
        s.run(2 * SUM_PERIOD);
        let mut late = 0;
        let mut slow = 0;
        let mut missing = 0;
        for (at, h, i) in &sent {
            let mut max = 0;
            for j in 0..30 {
                if *i == j {
                    continue;
                }
                match s.obs.deliveries.get(&(j, *h)) {
                    Some(t) => {
                        max = max.max(*t - at);
                        slow += usize::from(*t - at > 100)
                    }
                    None => missing += 1,
                }
            }
            late += usize::from(max > 6000);
        }
        eprintln!(
            "loss={loss} burst={burst}: {late}/{} late, {missing} missing, {slow} >100ms",
            sent.len()
        );
        assert_eq!(missing, 0);
        if loss == 0. {
            assert!(slow * 100 <= sent.len() * 29)
        }
        if loss == 0.05 && burst == 1. {
            assert!(late * 1000 <= sent.len())
        }
    }
}

#[test]
#[ignore]
fn c3_partition() {
    let mut s = Sim::new(30, 32, link(0.));
    s.logging = false;
    s.run(1000);
    s.partition(15, false);
    for r in 0..60 {
        for i in 0..30 {
            put(&mut s, i, "pump", &[r]);
        }
        s.run(10000)
    }
    assert!(!s.converged());
    s.partition(15, true);
    converge(&mut s);
    assert_eq!(s.node(29).db.get(s.id(0), "pump").unwrap().value(), [59]);
}

#[test]
#[ignore]
fn c4_restart() {
    for mode in 0..3 {
        let mut s = Sim::new(3, 55, link(0.));
        s.run(1000);
        let first = put(&mut s, 0, "first", b"snapshot");
        let old = s.node(0).snapshot();
        put(&mut s, 0, "second", b"recovery");
        put(&mut s, 0, "latest", b"old");
        s.run(2000);
        let fresh = s.node(0).snapshot();
        s.obs.deliveries.clear();
        s.restart(
            0,
            match mode {
                0 => &fresh,
                1 => &old,
                _ => &[],
            },
            mode == 2,
        );
        if mode < 2 {
            // The simulator restores synchronously. C6 measures actual MQTT
            // delivery from process launch on the namespace stand.
            assert_eq!(s.obs.deliveries[&(0, first)], s.now)
        } else {
            // Without its seq file the node writes after its startup window.
            assert!(s.publish(0, 0, "early", b"x", None).is_err());
            s.run(1000);
        }
        let h = put(&mut s, 0, "latest", b"new");
        let deadline = s.now + 2 * SUM_PERIOD;
        let mut converged = false;
        while s.now < deadline {
            s.run(100);
            converged |= s.converged();
        }
        assert!(converged, "restart mode {mode}");
        for i in 0..3 {
            let db = &s.node(i).db;
            assert_eq!(db.get(s.id(0), "latest").unwrap().hash, h);
            assert_eq!(db.get(s.id(0), "first").unwrap().hash, first);
            assert_eq!(db.get(s.id(0), "second").unwrap().value(), b"recovery");
        }
    }
}

#[test]
#[ignore]
fn c9_revoke_return() {
    let mut s = Sim::new(30, 99, link(0.05));
    s.logging = false;
    s.run(START_WAIT + 100);
    let old = put(&mut s, 29, "before", b"x");
    s.run(2000);
    let snapshot = s.node(29).snapshot();
    let mut m = manifest(29);
    m.serial = 2;
    let removal = m.sign(&root()).unwrap();
    s.act(Action::Load(0, removal.clone()));
    s.run(10000);
    for i in 0..29 {
        assert_eq!(s.node(i).db.manifest.serial, 2, "node {i}")
    }
    // The revoked member gets nothing and is isolated: it still writes on
    // the old manifest, but nobody takes its records or sends it new ones.
    assert_eq!(s.node(29).db.manifest.serial, 1);
    let revoked = put(&mut s, 29, "revoked", b"x");
    let private = put(&mut s, 0, "private", b"secret");
    s.run(2 * SUM_PERIOD);
    assert!(!s.obs.deliveries.contains_key(&(29, private)));
    assert!((0..29).all(|i| !s.obs.deliveries.contains_key(&(i, revoked))));
    // The operator loads the removal on it: it saves the manifest and stops.
    s.act(Action::Load(29, removal));
    assert!(!s.running(29));
    // Readmission: a newer manifest names it again and `rtsk join` brings
    // it to the node, which keeps its last snapshot.
    let mut m = manifest(30);
    m.serial = 3;
    let back = m.sign(&root()).unwrap();
    s.act(Action::Load(0, back.clone()));
    s.run(10000);
    s.join(29, back, &snapshot);
    s.run(2 * SUM_PERIOD);
    assert_eq!(
        s.node(29).db.get(s.id(0), "private").unwrap().value(),
        b"secret"
    );
    assert!(s.obs.deliveries.contains_key(&(1, old)));
    let again = put(&mut s, 29, "again", b"x");
    s.run(10000);
    assert!((0..29).all(|i| s.obs.deliveries.contains_key(&(i, again))));
}

#[test]
#[ignore]
fn c11_offline_four_days() {
    let mut s = Sim::new(3, 59, link(0.));
    s.run(1000);
    s.publish(0, 0, "removed", b"old", Some(TTL_MAX as u32))
        .unwrap();
    s.publish(0, 0, "short", b"gone", Some(60)).unwrap();
    s.publish(0, 0, "long", b"kept", Some(TTL_MAX as u32))
        .unwrap();
    s.run(1000);
    let snapshot = s.node(2).snapshot();
    s.stop(2);
    s.publish(0, 0, "removed", &[], None).unwrap();
    s.run(1000);
    // Advance all clocks together across four idle days, then let GC run.
    for i in 0..3 {
        s.set_clock(i, 4 * 86400 * 1000)
    }
    s.run(61_000);
    s.restart(2, &snapshot, false);
    s.run(2 * SUM_PERIOD);
    for i in 0..3 {
        let db = &s.node(i).db;
        // A renewed deletion marker may be required by shadow_until.
        let removed = db.get(s.id(0), "removed");
        assert!(removed.is_none_or(|r| r.flags & 1 == 1));
        assert_eq!(
            removed.map(|r| r.hash),
            s.node(0).db.get(s.id(0), "removed").map(|r| r.hash)
        );
        assert!(db.get(s.id(0), "short").is_none());
        assert_eq!(db.get(s.id(0), "long").unwrap().value(), b"kept");
    }
}

#[test]
#[ignore]
fn c5_full_replica() {
    // One accessible replica contains all 30 authors. Keep the other
    // replicas offline to require a single shared 10 Mbit/s ingress.
    let mut s = Sim::new(31, 10, link(0.));
    s.logging = false;
    for i in 1..=30 {
        s.stop(i)
    }
    s.run(1000);
    let now = s.unix_ms(0) / 1000;
    let db = &mut s.node_mut(0).db;
    for author in 0..30 {
        let k = key(author);
        let a = id(k.verifying_key().as_bytes());
        let mut prev = db.mark(a);
        for part in 0..4 {
            let path = format!("bulk/{part}");
            // Fixed fields + signature take 114 bytes per record.
            let bytes = vec![author as u8; QUOTA_BYTES / 4 - 114 - path.len()];
            let record = Record::sign(
                &k,
                prev + 1,
                prev,
                Write {
                    path: &path,
                    value: &bytes,
                    props: &[],
                    flags: 2,
                    expires: now + APP_TTL,
                },
            )
            .unwrap();
            assert_eq!(record.raw.len(), QUOTA_BYTES / 4);
            db.accept(record, now).unwrap();
            prev += 1;
        }
        if a == db.own {
            db.next = prev + 1
        }
    }
    s.set_bandwidth(30, 10_000_000);
    s.restart(30, &[], true);
    s.run(240000);
    let bytes = s
        .node(30)
        .db
        .records
        .values()
        .filter(|r| r.path.starts_with("bulk/"))
        .map(|r| r.raw.len())
        .sum::<usize>();
    assert_eq!(bytes, QUOTA_BYTES * 30);
}

#[test]
#[ignore]
fn change_address_and_cold_start() {
    let mut s = Sim::new(4, 22, link(0.));
    s.run(1000);
    s.act(Action::Address(1, ([10, 0, 1, 1], 7400).into()));
    s.run(1000);
    let h = put(&mut s, 1, "moved", b"moved");
    s.run(1000);
    assert_eq!(s.node(2).db.get(s.id(1), "moved").unwrap().hash, h);
    let snapshots: Vec<_> = (0..4).map(|i| s.node(i).snapshot()).collect();
    for i in 0..4 {
        s.stop(i)
    }
    for (i, b) in snapshots.iter().enumerate() {
        s.restart(i, b, false)
    }
    converge(&mut s);
}

#[test]
#[ignore]
fn offline_p4_and_rotation_during_partition() {
    let mut s = Sim::new(3, 73, link(0.));
    s.run(1000);
    let mut m = manifest(3);
    m.serial += 1;
    m.nodes[2].accept_to.push(Rule {
        from: vec!["node-0".into()],
        paths: vec!["switch".into()],
    });
    s.act(Action::Load(0, m.sign(&root()).unwrap()));
    s.run(1000);
    // The senders refuse what the rule does not allow.
    assert_eq!(s.publish(1, 2, "switch", b"on", None), Err(Reason::Acl));
    assert_eq!(s.publish(0, 2, "other", b"on", None), Err(Reason::Acl));
    let snapshot = s.node(2).snapshot();
    s.stop(2);
    s.publish(0, 2, "switch", b"on", None).unwrap();
    s.restart(2, &snapshot, false);
    s.run(2 * SUM_PERIOD);
    // The offline recipient gets the request as a record of its author,
    // for its application to act on; it signs nothing itself.
    let request = format!("_to/{}/switch", hex(&s.id(2)));
    assert_eq!(s.node(2).db.get(s.id(0), &request).unwrap().value(), b"on");
    assert!(s.node(2).db.get(s.id(2), "switch").is_none());
    s.partition(2, false);
    let new = key(253);
    m.root_keys.push(hex(new.verifying_key().as_bytes()));
    m.serial += 1;
    s.act(Action::Load(0, m.sign(&root()).unwrap()));
    s.run(2000);
    assert_eq!(s.node(2).db.manifest.serial, 2);
    s.partition(2, true);
    s.run(2 * SUM_PERIOD);
    assert_eq!(s.node(2).db.manifest.serial, 3);
    m.root_keys.remove(0);
    m.serial += 1;
    s.act(Action::Load(0, m.sign(&new).unwrap()));
    s.run(1000);
    for i in 0..3 {
        assert_eq!(s.node(i).db.manifest.serial, 4)
    }
}

#[test]
#[ignore]
fn quota_and_clone() {
    let mut s = Sim::new(3, 7, link(0.));
    s.run(1000);
    for i in 0..QUOTA_TOPICS {
        put(&mut s, 0, &format!("quota/{i}"), b"first");
    }
    assert!(s.publish(0, 0, "overflow", b"more", None).is_err());
    s.run(10000);
    let original = s.node(1).db.get(s.id(0), "quota/0").unwrap();
    let clone = Record::sign(
        &key(0),
        original.seq,
        original.prev,
        Write {
            path: &original.path,
            value: b"other",
            props: &[],
            flags: 2,
            expires: original.expires,
        },
    )
    .unwrap();
    let expected = clone.hash.min(original.hash);
    let now = s.unix_ms(1) / 1000;
    let _ = s.node_mut(1).db.accept(clone, now);
    assert_eq!(s.node(1).db.get(s.id(0), "quota/0").unwrap().hash, expected);
    assert_eq!(s.node(1).db.clones, 1);
}

#[test]
#[ignore]
fn cpu_dip() {
    for reserve in [1.25, 2.] {
        let mut s = Sim::new(3, 92, link(0.));
        s.run(1000);
        // 20 packets/s with a 30 second dip to 2 packets/s.
        s.set_cpu(1, Some(20. * reserve));
        s.schedule(11000, Action::Cpu(1, Some(2.)));
        s.schedule(41000, Action::Cpu(1, Some(20. * reserve)));
        for i in 0..1000u16 {
            put(&mut s, 0, &format!("sensor/{}", i % 200), &i.to_be_bytes());
            s.run(50)
        }
        s.set_cpu(1, None);
        converge(&mut s);
        assert_eq!(
            s.node(1).db.get(s.id(0), "sensor/199").unwrap().value(),
            999u16.to_be_bytes()
        );
    }
}

#[test]
#[ignore]
fn expired_tombstone_after_author_loses_snapshot() {
    // A node restored from an old snapshot keeps a record whose tombstone
    // has expired until the record itself expires: no stream deletes
    // records (D-11). The copy must not spread back to the other nodes.
    let mut s = Sim::new(3, 33, link(0.));
    s.run(1000);
    s.publish(0, 0, "orphan", b"old", Some(TTL_MAX as u32))
        .unwrap();
    s.run(1000);
    let stale = s.node(2).snapshot();
    s.stop(2);
    // A lost snapshot erased shadow_until. The author deletes the topic
    // before receiving the backed-up version from its live partner.
    s.restart(0, &[], false);
    s.publish(0, 0, "orphan", &[], None).unwrap();
    // The live nodes repair the author before its tombstone expires; the
    // clock step itself fires no timer (D-19).
    s.run(2 * SUM_PERIOD);
    for i in 0..3 {
        s.set_clock(i, 4 * 86400 * 1000)
    }
    s.run(61_000);
    for i in 0..2 {
        assert!(s.node(i).db.get(s.id(0), "orphan").is_none())
    }
    s.restart(2, &stale, false);
    assert!(s.node(2).db.get(s.id(0), "orphan").is_some());
    s.run(2 * SUM_PERIOD);
    assert!(s.node(2).db.get(s.id(0), "orphan").is_some());
    for i in 0..2 {
        assert!(s.node(i).db.get(s.id(0), "orphan").is_none())
    }
    for i in 0..3 {
        s.set_clock(i, (TTL_MAX as i64 + 86400) * 1000)
    }
    s.run(2 * SUM_PERIOD);
    for i in 0..3 {
        assert!(s.node(i).db.get(s.id(0), "orphan").is_none())
    }
}

/// One or more hours of continuous updates with overlapping link, CPU and restart faults.
#[test]
#[ignore]
fn mixed_load_hour() {
    let mut s = Sim::new(
        6,
        902,
        Link {
            duplicate: 0.02,
            ..link(0.05)
        },
    );
    s.logging = false;
    // Fresh nodes write once their startup window has closed.
    s.run(START_WAIT + 100);
    let hours = std::env::var("RTSK_SIM_HOURS")
        .map(|v| v.parse::<u16>().unwrap())
        .unwrap_or(1);
    assert!((1..=72).contains(&hours));
    let rounds = hours * 360;
    for round in 0..rounds {
        match round % 60 {
            5 => s.partition(3, false),
            6 => s.set_cpu(4, Some(3.)),
            8 => {
                let snap = s.node(1).snapshot();
                s.restart(1, &snap, false);
            }
            10 => s.partition(3, true),
            12 => s.set_cpu(4, None),
            _ => {}
        }
        let path = format!("sensor/{}", round % 8);
        for i in 0..6 {
            put(&mut s, i, &path, &round.to_be_bytes());
        }
        if round % 15 == 0 {
            put(&mut s, 3, "image", &vec![round as u8; 65536]);
        }
        s.run(10000);
    }
    converge(&mut s);
    for i in 0..6 {
        let db = &s.node(i).db;
        for j in 0..6 {
            for k in 0..8u16 {
                let path = format!("sensor/{k}");
                assert_eq!(
                    db.get(s.id(j), &path).unwrap().value(),
                    (rounds - 8 + k).to_be_bytes()
                );
            }
        }
        assert_eq!(
            db.get(s.id(3), "image").unwrap().value(),
            vec![(rounds - 15) as u8; 65536]
        );
    }
}
#[test]
#[ignore]
fn restart_from_old_snapshot_does_not_bridge_a_lost_tail() {
    // D-12: the author and a third node both miss "second". The author's
    // first writes after the restart must not carry the third node's mark
    // over that tail.
    let mut s = Sim::new(3, 55, link(0.));
    // Let the startup window close and one summary cycle chain the marks.
    s.run(START_WAIT + SUM_PERIOD + 1000);
    put(&mut s, 0, "first", b"snapshot");
    s.run(2000);
    let old = s.node(0).snapshot();
    let p = s.node(2).snapshot();
    s.stop(2);
    put(&mut s, 0, "second", b"lost tail");
    s.run(2000);
    s.restart(0, &old, false);
    s.restart(2, &p, false);
    put(&mut s, 0, "latest", b"new");
    s.run(START_WAIT + 3 * SUM_PERIOD);
    for i in 0..3 {
        let db = &s.node(i).db;
        assert!(db.get(s.id(0), "second").is_some(), "node {i}");
        assert!(db.get(s.id(0), "latest").is_some(), "node {i}");
    }
}
#[test]
#[ignore]
fn mixed_mtus_push_and_repair() {
    // The paths of node 3 carry at most 576 bytes, the others 1500; each
    // node sends at the route MTU its host finds per address.
    let mut s = Sim::new(4, 77, link(0.));
    s.set_mtu(3, MTU_MIN);
    s.run(START_WAIT + SUM_PERIOD + 1000);
    for i in 0..4 {
        put(&mut s, i, &format!("live/{i}"), &[i as u8; 1000]);
    }
    s.run(5000);
    for i in 0..4 {
        for j in 0..4 {
            assert!(
                s.node(j).db.get(s.id(i), &format!("live/{i}")).is_some(),
                "{i} to {j}"
            );
        }
    }
    let snapshot = s.node(3).snapshot();
    s.stop(3);
    for k in 0..5 {
        put(&mut s, 1, &format!("missed/{k}"), &[k; 1100]);
    }
    s.run(1000);
    s.restart(3, &snapshot, false);
    converge(&mut s);
    for k in 0..5 {
        assert!(s.node(3).db.get(s.id(1), &format!("missed/{k}")).is_some());
    }
    assert!(s.converged());
    // The route between nodes 1 and 2 shrinks while they run: a datagram
    // above it fails as EMSGSIZE and the host probes again. Datagrams
    // already numbered keep their size and are lost; the peer goes down,
    // and the new session queues the pushes again at the new size.
    s.links[1][2].mtu = 800;
    s.links[2][1].mtu = 800;
    for k in 0..3 {
        put(&mut s, 1, &format!("shrunk/{k}"), &[k; 1400]);
    }
    converge(&mut s);
    for j in 0..4 {
        for k in 0..3 {
            assert!(s.node(j).db.get(s.id(1), &format!("shrunk/{k}")).is_some());
        }
    }
    assert!(s.converged());
}

/// D-19: the wall clocks stepped back an hour, then forward a day,
/// move no protocol timer. Pushes with their retries and repair arrive on
/// schedule, statuses with more than half of their lifetime left are not
/// published again, a step past half of it publishes them, and the forward
/// step expires records as before.
#[test]
fn wall_clock_steps() {
    let mut s = Sim::new(5, 19, link(0.05));
    // Fresh nodes write once their startup window has closed.
    s.run(START_WAIT + 100);
    let status = |s: &Sim| s.node(1).db.get(s.id(0), "_node").unwrap().seq;
    for (round, steps) in [[-3_600_000; 5], [86_400_000; 5]].into_iter().enumerate() {
        for (i, step) in steps.into_iter().enumerate() {
            s.set_clock(i, step)
        }
        let before = status(&s);
        if round == 0 {
            s.publish(0, 0, "short", b"1", Some(3600)).unwrap();
        }
        let start = s.now;
        let hashes: Vec<_> = (0..5)
            .map(|i| put(&mut s, i, "x", &[round as u8]))
            .collect();
        s.run(6000);
        for (i, h) in hashes.iter().enumerate() {
            for j in 0..5 {
                let at = s.obs.deliveries.get(&(j, *h));
                assert!(at.is_some_and(|t| t - start <= 6000), "{round}: {i} to {j}");
            }
        }
        s.run(120_000);
        converge(&mut s);
        assert_eq!(status(&s), before, "{round}: status republished");
    }
    let before = status(&s);
    for i in 0..5 {
        s.set_clock(i, 2 * 86_400_000)
    }
    s.run(1000);
    assert!(status(&s) > before, "no status at half of its lifetime");
    for i in 0..5 {
        assert!(s.node(i).db.get(s.id(0), "short").is_none());
        assert!(s.node(i).db.get(s.id(0), "x").is_some());
    }
}

/// A node restarted with its clock a year behind the wall time in its
/// snapshot signs nothing and keeps every record; peers' records it refuses
/// as `future` raise no mark. Once the clock is corrected it writes again
/// and repair brings what it refused.
#[test]
fn clock_behind_the_floor() {
    let mut s = Sim::new(3, 23, link(0.05));
    s.run(START_WAIT + 100);
    put(&mut s, 2, "before", b"1");
    converge(&mut s);
    let snapshot = s.node(2).snapshot();
    let year = 365 * 86_400_000;
    s.set_clock(2, -year);
    s.restart(2, &snapshot, false);
    assert!(s.node(2).clock_behind(rtsk_core::node::Now {
        mono: s.now,
        unix: s.unix_ms(2) / 1000
    }));
    assert_eq!(
        s.publish(2, 2, "x", b"1", None),
        Err(rtsk_core::record::Reason::Clock)
    );
    let refused = put(&mut s, 0, "while-behind", b"1");
    s.run(2 * SUM_PERIOD);
    assert!(!s.obs.deliveries.contains_key(&(2, refused)));
    assert!(s.node(2).db.get(s.id(2), "before").is_some());
    assert!(s.node(2).db.mark(s.id(0)) < s.node(1).db.mark(s.id(0)));
    let behind = s
        .obs
        .logs
        .iter()
        .filter(|l| l["node"] == 2 && l["event"] == "clock")
        .count();
    assert!(behind >= 2 * SUM_PERIOD as usize / GC_PERIOD as usize - 1);
    let status = |s: &Sim| s.node(0).db.get(s.id(2), "_node").unwrap().seq;
    let old_status = status(&s);
    // The clock is corrected.
    s.set_clock(2, 0);
    s.run(100);
    let own = put(&mut s, 2, "after", b"1");
    converge(&mut s);
    assert!(s.obs.deliveries.contains_key(&(2, refused)));
    assert!(s.obs.deliveries.contains_key(&(0, own)));
    // The status skipped while behind goes out at once.
    assert!(status(&s) > old_status);
}
