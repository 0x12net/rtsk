//! Cross-packet semantics from a client's perspective.
use rtsk_mqtt::{Broker, Now, Record, Rights, codec::*};
use std::sync::Arc;

/// Both clocks at `s` seconds.
fn at(s: u64) -> Now {
    Now {
        mono: s * 1000,
        unix: s,
    }
}
fn connect() -> Connect {
    Connect {
        clean: false,
        id: "client".into(),
        user: "u".into(),
        password: None,
        keep: 60,
        props: Props {
            receive: Some(1),
            expiry: Some(120),
            ..Default::default()
        },
        will: None,
    }
}
fn broker() -> Broker {
    let mut b = Broker::new([1; 16], 16384);
    b.set_names(names(&[("a", 1), ("b", 2)]));
    b
}
fn names(l: &[(&str, u8)]) -> std::collections::BTreeMap<String, [u8; 16]> {
    l.iter().map(|(n, i)| (n.to_string(), [*i; 16])).collect()
}
fn record(value: u8) -> Record {
    Record {
        value: Arc::new(vec![value]),
        props: vec![],
        expires: 100,
        retain: true,
        origin: 0,
    }
}
fn publish(b: &[u8]) -> Publish {
    let (off, end) = frame(b).unwrap().unwrap();
    let Packet::Publish(p) = decode(b[0], &b[off..end]).unwrap() else {
        panic!()
    };
    p
}
#[test]
fn resume_retries_original_before_latest_and_rechecks_rights() {
    let mut b = broker();
    let setup = connect();
    let (mut c, _) = b.open(&setup, Rights::default(), 1, at(0));
    b.control(&c, Packet::Subscribe(1, None, vec![("#".into(), 1)]))
        .unwrap();
    b.stored(([2; 16], "temp".into()), record(1));
    let sent = publish(&b.next(&mut c, 1).unwrap());
    assert_eq!(sent.flags, 2);
    assert_eq!(sent.value, [1]);
    b.close(&c, at(2));
    b.stored(([2; 16], "temp".into()), record(2));
    b.stored(([2; 16], "private".into()), record(3));
    let acl = Rights {
        subscribe: Some(vec!["b/temp".into()]),
        publish: Some(vec![]),
    };
    let (mut c, present) = b.open(&setup, acl, 2, at(5));
    assert!(present);
    let resumed = publish(&b.next(&mut c, 6).unwrap());
    assert_eq!(resumed.value, [1]);
    assert_eq!(resumed.flags, 10);
    assert_eq!(resumed.id, sent.id);
    assert_eq!(resumed.props.ttl, Some(94));
    assert!(b.next(&mut c, 6).is_none());
    b.control(&c, Packet::Ack(64, resumed.id)).unwrap();
    let resumed = publish(&b.next(&mut c, 6).unwrap());
    assert_eq!(resumed.value, [2]);
    assert_eq!(resumed.flags, 2);
    assert_eq!(resumed.props.ttl, Some(94));
    b.control(&c, Packet::Ack(64, resumed.id)).unwrap();
    assert!(b.next(&mut c, 7).is_none());
    assert_eq!(b.route(&c, &resumed), Err(0x87));
}
#[test]
fn qos2_survives_resume_until_pubrel() {
    let mut b = broker();
    let setup = connect();
    let (mut c, _) = b.open(&setup, Rights::default(), 1, at(1));
    for id in 1..=256 {
        let p = Publish {
            flags: 4,
            id,
            topic: "a/x".into(),
            value: vec![],
            props: Props::default(),
        };
        assert_eq!(b.duplicate(&c, &p), None);
        assert_eq!(b.finish(&mut c, &p, 0)[0], 80);
    }
    b.close(&c, at(2));
    let (c, present) = b.open(&setup, Rights::default(), 2, at(3));
    assert!(present);
    let mut p = Publish {
        flags: 12,
        id: 257,
        topic: "a/x".into(),
        value: vec![],
        props: Props::default(),
    };
    assert_eq!(b.duplicate(&c, &p), Some(0x93));
    p.id = 1;
    assert_eq!(b.duplicate(&c, &p), Some(0));
    for ack in [0, 146] {
        assert_eq!(
            b.control(&c, Packet::Ack(98, 1)).unwrap(),
            [112, 3, 0, 1, ack]
        );
    }
    assert_eq!(b.duplicate(&c, &p), None);
}
#[test]
fn packet_limit_and_aliases_are_connection_local() {
    let mut b = broker();
    let mut setup = connect();
    setup.props.max = Some(8);
    setup.props.aliases = 1;
    let (mut c, _) = b.open(&setup, Rights::default(), 1, at(0));
    b.control(&c, Packet::Subscribe(1, None, vec![("a/temp".into(), 0)]))
        .unwrap();
    let topic = ([1; 16], "temp".to_owned());
    b.stored(topic.clone(), record(42));
    assert!(b.next(&mut c, 1).is_none());
    for token in [2, 3] {
        b.close(&c, at(2));
        setup.props.max = Some(1000);
        (c, _) = b.open(&setup, Rights::default(), token, at(3));
        for first in [true, false] {
            b.stored(topic.clone(), record(42));
            let p = publish(&b.next(&mut c, 4).unwrap());
            assert_eq!(p.topic.is_empty(), !first);
            assert_eq!(p.props.alias, Some(1));
        }
    }
}

#[test]
fn resume_respects_window_order_expiry_and_permissions() {
    let mut b = broker();
    let mut setup = connect();
    setup.props.receive = Some(8);
    setup.props.aliases = 4;
    let (mut c, _) = b.open(&setup, Rights::default(), 1, at(0));
    b.control(&c, Packet::Subscribe(1, None, vec![("#".into(), 1)]))
        .unwrap();
    for (i, path) in ["private", "expired", "temp", "temp"].iter().enumerate() {
        let mut r = record(i as u8);
        if i == 1 {
            r.expires = 3;
        }
        b.stored(([2; 16], path.to_string()), r);
        let sent = publish(&b.next(&mut c, 1).unwrap());
        assert_eq!(sent.id, i as u16 + 1);
        assert_eq!(sent.topic.is_empty(), i == 3);
    }
    b.close(&c, at(2));
    let acl = Rights {
        subscribe: Some(vec!["b/temp".into(), "b/expired".into()]),
        publish: None,
    };
    let (mut c, _) = b.open(&connect(), acl, 2, at(4));
    for id in [3, 4] {
        let retry = publish(&b.next(&mut c, 4).unwrap());
        assert_eq!((retry.flags, retry.id), (10, id));
        assert_eq!(retry.value, [id as u8 - 1]);
        assert!(retry.topic.ends_with("/temp"));
        assert_eq!(retry.props.alias, None);
        assert!(b.next(&mut c, 4).is_none());
        b.control(&c, Packet::Ack(64, id)).unwrap();
    }
    assert!(b.next(&mut c, 4).is_none());
}

#[test]
fn large_payload_is_shared_and_backpressure_coalesces_unsent_updates() {
    let mut b = broker();
    let mut setup = connect();
    setup.props.receive = Some(8);
    let (mut c, _) = b.open(&setup, Rights::default(), 1, at(0));
    b.control(&c, Packet::Subscribe(1, None, vec![("#".into(), 1)]))
        .unwrap();
    let t = ([2; 16], "image".to_string());
    for i in 1..=3 {
        let mut r = record(i);
        r.value = Arc::new(vec![i; 1 << 20]);
        let value = r.value.clone();
        b.stored(t.clone(), r);
        let out = b.outbound(&mut c, 1);
        if i == 1 {
            let out = out.unwrap();
            assert!(Arc::ptr_eq(&out.payload, &value));
            assert!(out.header.len() < 100);
        } else {
            assert!(out.is_none());
        }
    }
    b.control(&c, Packet::Ack(64, 1)).unwrap();
    let out = b.outbound(&mut c, 2).unwrap();
    assert_eq!(out.payload.as_ref().as_ref()[0], 3);
}

#[test]
fn exclusion_discards_pending_delivery_even_after_rejoin() {
    let mut b = broker();
    let setup = connect();
    let (mut c, _) = b.open(&setup, Rights::default(), 1, at(0));
    b.control(&c, Packet::Subscribe(1, None, vec![("#".into(), 1)]))
        .unwrap();
    b.stored(([2; 16], "temp".into()), record(7));
    assert!(b.next(&mut c, 1).is_some());
    b.close(&c, at(2));
    b.set_names(names(&[("b", 2)]));
    b.prune(|_, _| false);
    b.set_names(names(&[("a", 1), ("b", 2)]));
    let (mut c, _) = b.open(&setup, Rights::default(), 2, at(3));
    assert!(b.next(&mut c, 4).is_none());
}
