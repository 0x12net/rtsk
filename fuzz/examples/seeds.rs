//! Writes the seed corpora, built like the inputs of the unit tests, into
//! `<dir>/<target>/` (default `fuzz/corpus`): `cargo run --example seeds [dir]`.
use rtsk_core::{
    id::*,
    wire::{Msg, Op},
};
use rtsk_fuzz::*;
use std::{fs, path::Path};

fn mqtt() -> Vec<Vec<u8>> {
    use rtsk_mqtt::codec::{field, packet};
    let connect = packet(
        16,
        b"\0\x04MQTT\x05\xc6\0\x3c\x05\x11\0\0\0\x0a\0\x02c1\
          \x03\x01\x01\0\0\x04will\0\x02hi\0\x04user\0\x04pass",
    );
    let mut publish = vec![];
    field(&mut publish, b"sensor/t1");
    publish.extend([0, 1]);
    let props = [
        1, 1, 3, 0, 1, 120, 8, 0, 1, 97, 9, 0, 1, 255, 38, 0, 1, 97, 0, 1, 98, 35, 0, 1,
    ];
    publish.push(props.len() as u8);
    publish.extend(props);
    publish.extend(b"21.5");
    let publish = packet(50, &publish);
    let qos0 = packet(48, &[0, 1, 97, 2, 1, 0, 255]);
    let subscribe = packet(
        130,
        &[0, 1, 2, 11, 1, 0, 3, b'a', b'/', b'#', 1, 0, 1, b'+', 2],
    );
    let unsubscribe = packet(162, &[0, 1, 0, 0, 1, 35]);
    let acks: Vec<u8> = [64, 80, 98, 112]
        .iter()
        .flat_map(|h| packet(*h, &[0, 1, 0, 0]))
        .collect();
    let ping = packet(192, &[]);
    let disconnect = packet(224, &[4, 5, 17, 0, 0, 0, 1]);
    let legacy = packet(16, b"\x00\x04MQTT\x04");
    let session = [
        connect.clone(),
        subscribe.clone(),
        publish.clone(),
        acks.clone(),
        ping.clone(),
        disconnect.clone(),
    ]
    .concat();
    vec![
        connect,
        publish,
        qos0,
        subscribe,
        unsubscribe,
        acks,
        ping,
        disconnect,
        legacy,
        session,
        packet(48, &[0; 200]),
    ]
}

fn client_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![(fin as u8) << 7 | opcode];
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    match payload.len() {
        n if n < 126 => out.push(0x80 | n as u8),
        n if n <= u16::MAX as usize => {
            out.push(0x80 | 126);
            out.extend((n as u16).to_be_bytes());
        }
        n => {
            out.push(0x80 | 127);
            out.extend((n as u64).to_be_bytes());
        }
    }
    out.extend(mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

fn ws() -> Vec<Vec<u8>> {
    const REQ: &[u8] = b"GET /mqtt HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
        Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n";
    let m = mqtt();
    let session = &m[9];
    let (a, b) = session.split_at(session.len() / 2);
    let frames = [
        client_frame(false, 2, a),
        client_frame(true, 9, b"ping"),
        client_frame(true, 0, b),
        client_frame(true, 10, b""),
        client_frame(true, 8, &1000u16.to_be_bytes()),
    ]
    .concat();
    vec![
        REQ.to_vec(),
        [REQ, &frames].concat(),
        [REQ, &client_frame(true, 2, &m[0])].concat(),
        [REQ, &client_frame(true, 2, &[0; 300])].concat(),
        REQ.replace_version(),
        frames,
    ]
}
trait Version {
    fn replace_version(&self) -> Vec<u8>;
}
impl Version for [u8] {
    fn replace_version(&self) -> Vec<u8> {
        String::from_utf8_lossy(self)
            .replace("Version: 13", "Version: 8")
            .into_bytes()
    }
}

fn snapshots() -> Vec<Vec<u8>> {
    let empty = db().snapshot();
    let mut d = db();
    for r in records() {
        let _ = d.accept(r, 100);
    }
    let full = d.snapshot();
    let mut out = vec![];
    for s in [empty, full] {
        // The target appends the checksum itself; the whole file is a seed too.
        out.push(s[..s.len() - 32].to_vec());
        out.push(s);
    }
    out
}

fn manifests() -> Vec<Vec<u8>> {
    let mut plain = manifest();
    for n in &mut plain.nodes {
        n.accept_to.clear();
        n.tags.clear();
        n.addr.clear();
    }
    vec![
        signed_manifest(),
        serde_json::to_vec(&manifest()).unwrap(),
        serde_json::to_vec_pretty(&manifest()).unwrap(),
        serde_json::to_vec(&plain).unwrap(),
    ]
}

/// One datagram of the `datagram` target: kind, control, length, body.
fn chunk(m: &Msg, control: u8) -> Vec<u8> {
    let (kind, body) = body(m);
    let mut out = vec![kind, control];
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

fn datagrams() -> Vec<Vec<u8>> {
    let rs = records();
    let raw = |i: usize| rs[i].raw.to_vec();
    let big = record(3, 9, "big", &vec![7; 3000], &[], 0);
    let h = hash(&big.raw);
    let len = big.raw.len() as u32;
    let msgs = [
        Msg::Init([6; 16]),
        Msg::Resp([1; 16], [2; 16]),
        Msg::Conf([5; 16], [3; 16]),
        Msg::Rec(1, vec![raw(0)]),
        Msg::Rec(2, vec![raw(1), raw(2)]),
        Msg::Rec(3, vec![raw(3)]),
        Msg::Rec(4, vec![raw(4)]),
        Msg::Frag(5, h, len, 0, big.raw[..1000].to_vec()),
        Msg::Frag(5, h, len, 1000, big.raw[1000..2000].to_vec()),
        Msg::Frag(5, h, len, 2000, big.raw[2000..].to_vec()),
        Msg::Ack(vec![(1, 2), (5, 1)], 3),
        // Queries carry query 0, replies the msg_id they answer.
        Msg::Sync(6, 0, Op::Open(1, [9; 16], false)),
        Msg::Sync(14, 0, Op::Open(1, [9; 16], true)),
        Msg::Sync(7, 0, Op::Desc(vec![], vec![])),
        Msg::Sync(8, 0, Op::Desc(vec![peer().to_vec()], vec![])),
        Msg::Sync(9, 0, Op::Want(vec![peer().to_vec(), b"a".to_vec()], true)),
        Msg::Sync(10, 1, Op::Root(1, [9; 16], false)),
        Msg::Sync(
            11,
            2,
            Op::Node(
                true,
                None,
                vec![(own().to_vec(), [2; 16]), (peer().to_vec(), [1; 16])],
            ),
        ),
        Msg::Sync(
            12,
            3,
            Op::Flat(vec![
                (String::new(), 5, [3; 16]),
                ("b/c".into(), 7, [4; 16]),
            ]),
        ),
        Msg::Sync(13, 4, Op::Done),
    ];
    // A RESP seed answers the node's first INIT (control bit 4).
    let control = |m: &Msg| if matches!(m, Msg::Resp(..)) { 16 } else { 0 };
    let mut out: Vec<Vec<u8>> = msgs.iter().map(|m| chunk(m, control(m))).collect();
    out.push(
        msgs.iter()
            .map(|m| chunk(m, control(m)))
            .collect::<Vec<_>>()
            .concat(),
    );
    out.push(
        msgs.iter()
            .enumerate()
            .map(|(i, m)| chunk(m, i as u8 & 31))
            .collect::<Vec<_>>()
            .concat(),
    );
    out
}

/// The `sync` target: chunks of length and the frame after its msg_id.
fn syncs() -> Vec<Vec<u8>> {
    let ops = [
        Op::Open(1, [9; 16], false),
        Op::Open(1, [9; 16], true),
        Op::Desc(vec![], vec![]),
        Op::Desc(vec![peer().to_vec()], vec![]),
        Op::Want(vec![peer().to_vec(), b"a".to_vec()], true),
        Op::Root(1, [9; 16], false),
        Op::Node(
            true,
            Some((3, [4; 16])),
            vec![(own().to_vec(), [2; 16]), (peer().to_vec(), [1; 16])],
        ),
        Op::Flat(vec![
            (String::new(), 5, [3; 16]),
            ("b/c".into(), 7, [4; 16]),
        ]),
        Op::Done,
    ];
    let chunk = |op: &Op| {
        let (_, body) = body(&Msg::Sync(1, 0, op.clone()));
        let mut out = ((body.len() - 4) as u16).to_be_bytes().to_vec();
        out.extend(&body[4..]);
        out
    };
    let mut out: Vec<Vec<u8>> = ops.iter().map(chunk).collect();
    out.push(ops.iter().flat_map(chunk).collect());
    out
}

fn subs() -> Vec<Vec<u8>> {
    let me = hex(&own());
    let vals = [
        "[]".to_string(),
        r##"["#"]"##.into(),
        r##"["#","+/_to/+/#"]"##.into(),
        format!(r##"["{me}/a/#","{me}/b/+","+/_to/{me}/#"]"##),
        r##"["+/_x/#","+/a/+/c"]"##.into(),
    ];
    vals.iter()
        .map(|v| format!("{v}\0a/b\0_x/y\0cmd/run\0_to/{me}/q").into_bytes())
        .collect()
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "fuzz/corpus".into());
    let sets = [
        ("record", {
            let mut v: Vec<Vec<u8>> = records().iter().map(|r| r.raw.to_vec()).collect();
            v.push(signed_manifest());
            v
        }),
        ("snapshot", snapshots()),
        ("manifest", manifests()),
        ("mqtt", mqtt()),
        ("ws", ws()),
        ("datagram", datagrams()),
        ("sync", syncs()),
        ("sub", subs()),
    ];
    for (target, seeds) in sets {
        let d = Path::new(&dir).join(target);
        fs::create_dir_all(&d).expect("corpus directory");
        for (i, s) in seeds.iter().enumerate() {
            fs::write(d.join(format!("seed-{i:02}")), s).expect("seed file");
        }
        println!("{target}: {} seeds", seeds.len());
    }
}
