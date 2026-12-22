//! Fixtures shared by the fuzz targets and the seed generator: the keys,
//! manifest, base and node the unit tests use, so a target reaches past the
//! signature and MAC checks into the code behind them.
use ed25519_dalek::SigningKey;
use rtsk_core::{
    db::Db,
    id::*,
    manifest::{Manifest, Member, Rule},
    node::{Config, Node, Now},
    pair,
    record::{Record, Write},
    session,
    wire::{self, Msg, Nonce},
};
use std::net::SocketAddr;

/// The WebSocket parser of `rtsk-node` (I/O free), from its source file.
#[path = "../../rtsk-node/src/mqtt/ws.rs"]
pub mod ws;

/// Key `i` of the fixtures: 1 is the own node, 2 the root, 3 the peer.
pub fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
}
pub fn addr(i: u8) -> SocketAddr {
    ([10, 1, 1, i], 7400).into()
}
pub fn own() -> Id {
    id(key(1).verifying_key().as_bytes())
}
pub fn peer() -> Id {
    id(key(3).verifying_key().as_bytes())
}
pub fn roots() -> Vec<String> {
    vec![hex(key(2).verifying_key().as_bytes())]
}
fn member(i: u8, name: &str, tags: &[&str], accept_to: Vec<Rule>) -> Member {
    Member {
        key: hex(key(i).verifying_key().as_bytes()),
        name: name.into(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
        addr: vec![addr(i)],
        accept_to,
    }
}
/// The own node and a peer that may write requests to it.
pub fn manifest() -> Manifest {
    Manifest {
        v: 1,
        network: "n".into(),
        serial: 1,
        sync: None,
        root_keys: roots(),
        nodes: vec![
            member(
                1,
                "node",
                &["gw"],
                vec![Rule {
                    from: vec!["other".into(), "tag:gw".into()],
                    paths: vec!["cmd/#".into(), "x/+".into()],
                }],
            ),
            member(3, "other", &["gw"], vec![]),
        ],
    }
}
pub fn signed_manifest() -> Vec<u8> {
    manifest()
        .sign(&key(2))
        .expect("the fixture manifest is valid")
}
/// A base of the own node holding the fixture manifest and nothing else.
pub fn db() -> Db {
    Db::new(own(), &signed_manifest(), &roots()).expect("the fixture manifest verifies")
}
/// The run seed of the own node: the harness derives its nonces too.
pub const SEED: [u8; 32] = [9; 32];
pub fn ms(t: u64) -> Now {
    Now {
        mono: t,
        unix: t / 1000,
    }
}
/// The own node after its startup window, as `node_tests.rs` starts it.
pub fn node() -> Node {
    let mut n = Node::start(
        Config {
            key: key(1),
            roots: roots(),
            seed: SEED,
            addrs: vec![addr(1)],
            bootstrap: vec![],
            floor: 0,
            debug: false,
        },
        &signed_manifest(),
        &[],
        1000,
        ms(10_000),
    )
    .expect("the fixture node starts");
    n.reserved(ms(10_000), 11_024);
    n.tick(ms(10_000 + 120_000));
    n.out.clear();
    n
}
/// A record signed by fixture key `i`.
pub fn record(i: u8, seq: u64, path: &str, value: &[u8], props: &[u8], flags: u8) -> Record {
    Record::sign(
        &key(i),
        seq,
        Write {
            path,
            value,
            props,
            flags,
            expires: 1_000_000,
        },
    )
    .expect("a valid fixture record")
}
/// Sample records of every kind the unit tests sign: plain, with stored
/// MQTT properties, a tombstone, a request to the own node and a status.
pub fn records() -> Vec<Record> {
    let props = [
        &[1, 0, 1, 1][..],
        &[2, 0, 4, b't', b'e', b'x', b't'],
        &[3, 0, 1, b'r'],
        &[4, 0, 2, 0, 1],
        &[5, 0, 6, 0, 1, b'k', 0, 1, b'v'],
    ]
    .concat();
    let to = format!("_to/{}/cmd/run", hex(&own()));
    vec![
        record(3, 1, "a", b"x", &[], 0),
        record(3, 2, "sensor/t1", b"21.5", &props, 0),
        record(3, 3, "a", b"", &[], 3),
        record(3, 4, &to, b"go", &[], 0),
        record(3, 5, "_node", br#"{"mtu":1200}"#, &[], 0),
        record(1, 7, "own/x", b"y", &[], 0),
    ]
}
/// Datagrams from the peer (key 3) to the own node (key 1) in the current
/// wire format: the peer opens a session with the node as a member would
/// (INIT, then CONF with the responder nonce the node derives from its
/// seed), and a fuzz body then gets a valid header and session MAC.
pub struct Sealer {
    shared: [u8; 32],
    init: Nonce,
    resp: Nonce,
    counter: u64,
}
impl Default for Sealer {
    fn default() -> Self {
        let shared =
            pair::shared(&key(3), &key(1).verifying_key()).expect("fixture keys are strong");
        let init = [5; 16];
        Sealer {
            shared,
            init,
            resp: session::responder_nonce(&SEED, &peer(), &init, 0),
            counter: 0,
        }
    }
}
impl Sealer {
    /// INIT and CONF: after them the node holds the session of the sealer.
    pub fn handshake(&mut self) -> [Vec<u8>; 2] {
        let init = Msg::Init(self.init).encode(peer(), [0; 4], 0, &[0; 32]);
        self.counter = 1;
        let conf = Msg::Conf(self.init, self.resp).encode(
            peer(),
            session::tag(&self.init, &self.resp),
            1,
            &self.session_key(),
        );
        [init, conf]
    }
    /// The session key of the sealer, to open its datagrams again.
    pub fn session_key(&self) -> pair::Key {
        pair::session_key(&self.shared, peer(), own(), &self.init, &self.resp)
    }
    /// A datagram of `kind` with `body`. INIT gets no MAC, RESP the static
    /// pair key, every other type the session tag, a counter and the
    /// session key. Control bits: 0 a zero tag (no session), 1 the previous
    /// counter again, 4 a RESP that answers the node's own INIT
    /// (initiator nonce number `body[0] % 4` in place of the first 16
    /// body bytes).
    pub fn datagram(&mut self, kind: u8, control: u8, body: &[u8]) -> Vec<u8> {
        let open = kind == wire::INIT || kind == wire::RESP;
        if !open && (control & 2 == 0 || self.counter == 0) {
            self.counter += 1;
        }
        let tag = if open || control & 1 != 0 {
            [0; 4]
        } else {
            session::tag(&self.init, &self.resp)
        };
        let mut b = vec![rtsk_core::consts::PROTO, kind];
        b.extend(peer());
        b.extend(tag);
        b.extend(if open { 0 } else { self.counter }.to_be_bytes());
        if kind == wire::RESP && control & 16 != 0 && !body.is_empty() {
            b.extend(session::initiator_nonce(&SEED, u64::from(body[0] % 4)));
            b.extend(body.get(16..).unwrap_or_default());
        } else {
            b.extend(body);
        }
        let key = match kind {
            wire::INIT => return b,
            wire::RESP => pair::key(&self.shared, peer(), own()),
            _ => self.session_key(),
        };
        let mac = blake3::keyed_hash(&key, &b);
        b.extend(&mac.as_bytes()[..wire::MAC]);
        b
    }
}
/// The kind and body of an encoded datagram: what a `datagram` input
/// carries.
pub fn body(m: &Msg) -> (u8, Vec<u8>) {
    let b = m.encode(peer(), [0; 4], 1, &[0; 32]);
    let end = if matches!(m, Msg::Init(_)) {
        b.len()
    } else {
        b.len() - wire::MAC
    };
    (b[1], b[wire::PREFIX..end].to_vec())
}
