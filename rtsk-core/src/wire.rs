//! UDP payloads. Fixed-width fields have network byte order.
//!
//! Every datagram but INIT ends with a MAC: RESP under the static pair key
//! of sender and receiver ([`crate::pair`]), every other type under the key
//! of a session ([`crate::session`]), so the source address does not
//! identify a peer. INIT carries only the sender and a nonce: nothing
//! unauthenticated carries state.
use crate::{consts::*, id::*, pair::Key, record::*, tree::Path};
/// proto, type, sender, session tag and counter.
pub const PREFIX: usize = 30;
pub const MAC: usize = 16;
/// Bytes of an authenticated datagram outside its body.
pub const HEADER: usize = PREFIX + MAC;
pub const FRAG_HEADER: usize = HEADER + 28;
/// Bytes of a SYNC datagram outside its op fields.
pub const SYNC_HEADER: usize = HEADER + 9;
pub const ACK: u8 = 3;
pub const SYNC: u8 = 4;
pub const INIT: u8 = 8;
pub const RESP: u8 = 9;
pub const CONF: u8 = 10;
/// Bytes of INIT, RESP and CONF: a RESP is never larger than an INIT.
pub const HANDSHAKE: usize = HEADER + 32;
pub type Nonce = [u8; 16];
pub type Tag = [u8; 4];
/// The fixed fields of a datagram.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Head {
    pub kind: u8,
    pub sender: Id,
    /// Zero in INIT and RESP.
    pub tag: Tag,
    /// Zero in INIT and RESP, at least one in every other type.
    pub counter: u64,
}
fn mac(key: &Key, b: &[u8]) -> [u8; MAC] {
    blake3::keyed_hash(key, b).as_bytes()[..MAC]
        .try_into()
        .unwrap()
}
/// A sync op (PROTOCOL.md, Sync frames).
#[derive(Debug, PartialEq, Clone)]
pub enum Op {
    /// Serial and record hash of the installed manifest.
    /// Manifest serial and hash, and whether the initiator has not
    /// completed its first sync yet.
    Open(u64, Id, bool),
    /// A vertex and the segment after which its children are asked.
    Desc(Path, Vec<u8>),
    /// A vertex: its own record, or every record under it.
    Want(Path, bool),
    /// Serial, manifest hash and busy.
    Root(u64, Id, bool),
    /// More, the vertex's own record, children with their hashes.
    Node(bool, Option<(u64, Id)>, Vec<(Vec<u8>, Id)>),
    /// Records under the vertex: relative path, sequence and hash.
    Flat(Vec<(String, u64, Id)>),
    Done,
}
impl Op {
    pub fn query(&self) -> bool {
        matches!(self, Op::Open(..) | Op::Desc(..) | Op::Want(..))
    }
}
/// A path level: 1 to 64 letters, digits, dots, underscores or hyphens.
pub fn level(b: &[u8]) -> bool {
    (1..=64).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c))
}
/// Levels of a relative path: none for the empty one; None if invalid.
fn levels(b: &[u8]) -> Option<usize> {
    if b.is_empty() {
        return Some(0);
    }
    let n = b.split(|c| *c == b'/').count();
    (n <= 18 && b.split(|c| *c == b'/').all(level)).then_some(n)
}
fn put_vertex(b: &mut Vec<u8>, v: &Path) {
    let mut x = v.first().cloned().unwrap_or_default();
    x.extend(v[1.min(v.len())..].join(&b'/'));
    b.extend((x.len() as u16).to_be_bytes());
    b.extend(x)
}
fn vertex(r: &mut Reader) -> Check<Path> {
    let n = r.short()? as usize;
    let b = r.take(n)?;
    match n {
        0 => Ok(vec![]),
        1..16 => Err(Reason::Format),
        _ => {
            let mut v = vec![b[..16].to_vec()];
            levels(&b[16..]).ok_or(Reason::Format)?;
            if n > 16 {
                v.extend(b[16..].split(|c| *c == b'/').map(<[u8]>::to_vec))
            }
            Ok(v)
        }
    }
}
/// A segment: below the root an author ID, below an author a level.
pub fn segment(below: &Path, s: &[u8]) -> bool {
    if below.is_empty() {
        s.len() == 16
    } else {
        level(s)
    }
}
#[derive(Debug, PartialEq, Clone)]
pub enum Msg {
    Rec(u32, Vec<Vec<u8>>),
    Frag(u32, Id, u32, u32, Vec<u8>),
    Ack(Vec<(u32, u16)>, u16),
    /// msg_id, the query answered (zero in a query) and the op.
    Sync(u32, u32, Op),
    /// The initiator's nonce, unauthenticated.
    Init(Nonce),
    /// The initiator's and the responder's nonce, under the static key.
    Resp(Nonce, Nonce),
    /// Both nonces again, under the key of the session they make.
    Conf(Nonce, Nonce),
}
impl Msg {
    pub fn number(&self) -> Option<u32> {
        match self {
            Self::Rec(n, ..) | Self::Frag(n, ..) | Self::Sync(n, ..) => Some(*n),
            _ => None,
        }
    }
    /// The datagram from `a` in the session `tag` with `counter`,
    /// authenticated by `key`, the key from `a` to the receiver. INIT and
    /// RESP carry tag and counter zero; INIT ignores the key.
    pub fn encode(&self, a: Id, tag: Tag, counter: u64, key: &Key) -> Vec<u8> {
        let open = matches!(self, Self::Init(_) | Self::Resp(..));
        let mut b = vec![PROTO, 0];
        b.extend(a);
        b.extend(if open { [0; 4] } else { tag });
        b.extend(if open { 0 } else { counter }.to_be_bytes());
        macro_rules! fields {($($v:expr),*)=>{$(b.extend($v.to_be_bytes());)*}}
        use Msg::*;
        b[1] = match self {
            Rec(n, rs) => {
                fields!(n);
                for r in rs {
                    fields!((r.len() as u32));
                    b.extend(r)
                }
                1
            }
            Frag(n, h, len, off, data) => {
                fields!(n);
                b.extend(h);
                fields!(len, off);
                b.extend(data);
                2
            }
            Ack(ids, c) => {
                for (n, k) in ids {
                    fields!(n, k);
                }
                fields!(c);
                3
            }
            Sync(n, q, op) => {
                fields!(n, q);
                match op {
                    Op::Open(s, h, first) => {
                        b.push(1);
                        fields!(s);
                        b.extend(h);
                        b.push(*first as u8)
                    }
                    Op::Desc(v, after) => {
                        b.push(2);
                        put_vertex(&mut b, v);
                        b.push(after.len() as u8);
                        b.extend(after)
                    }
                    Op::Want(v, whole) => {
                        b.push(3);
                        put_vertex(&mut b, v);
                        b.push(u8::from(*whole))
                    }
                    Op::Root(s, h, busy) => {
                        b.push(4);
                        fields!(s);
                        b.extend(h);
                        b.push(u8::from(*busy))
                    }
                    Op::Node(more, own, children) => {
                        b.extend([5, u8::from(*more), u8::from(own.is_some())]);
                        if let Some((s, h)) = own {
                            fields!(s);
                            b.extend(h)
                        }
                        for (seg, h) in children {
                            b.push(seg.len() as u8);
                            b.extend(seg);
                            b.extend(h)
                        }
                    }
                    Op::Flat(list) => {
                        b.push(6);
                        for (rel, s, h) in list {
                            fields!((rel.len() as u16));
                            b.extend(rel.as_bytes());
                            fields!(s);
                            b.extend(h)
                        }
                    }
                    Op::Done => b.push(7),
                }
                SYNC
            }
            Init(n) => {
                b.extend(n);
                // In place of a second nonce and the MAC.
                b.extend([0; 32]);
                b[1] = INIT;
                return b;
            }
            Resp(i, r) => {
                b.extend(i);
                b.extend(r);
                RESP
            }
            Conf(i, r) => {
                b.extend(i);
                b.extend(r);
                CONF
            }
        };
        let m = mac(key, &b);
        b.extend(m);
        b
    }
    /// Check version, type and the fixed fields of a datagram of at most
    /// `mtu` bytes, before any key is looked up.
    pub fn head(bytes: &[u8], mtu: usize) -> Check<Head> {
        if bytes.len() > mtu.min(MTU_MAX) {
            return Err(Reason::Format);
        }
        let mut r = Reader(bytes);
        if r.byte()? != PROTO {
            return Err(Reason::Version);
        }
        let h = Head {
            kind: r.byte()?,
            sender: r.array()?,
            tag: r.array()?,
            counter: r.long()?,
        };
        let ok = match h.kind {
            1..=SYNC => bytes.len() >= HEADER && h.counter > 0,
            INIT => {
                bytes.len() == HANDSHAKE
                    && h.tag == [0; 4]
                    && h.counter == 0
                    && bytes[PREFIX + 16..] == [0; 32]
            }
            RESP => bytes.len() == HANDSHAKE && h.tag == [0; 4] && h.counter == 0,
            CONF => bytes.len() == HANDSHAKE && h.counter > 0,
            _ => false,
        };
        if !ok {
            return Err(Reason::Format);
        }
        Ok(h)
    }
    /// The nonces of an INIT (the second is zero), RESP or CONF whose head
    /// passed [`Msg::head`], before its MAC is checked.
    pub fn nonces(bytes: &[u8]) -> (Nonce, Nonce) {
        let n = |i: usize| bytes[PREFIX + i..PREFIX + i + 16].try_into().unwrap();
        (n(0), n(16))
    }
    /// The message of a datagram whose head passed [`Msg::head`]: a wrong
    /// MAC under `key` is `mac`, before the body is read. Only an INIT has
    /// no key.
    pub fn open(bytes: &[u8], h: &Head, key: Option<&Key>) -> Check<Self> {
        use Msg::*;
        if h.kind == INIT {
            return Ok(Init(Self::nonces(bytes).0));
        }
        let k = key.ok_or(Reason::Mac)?;
        let end = bytes.len() - MAC;
        // Constant time: the difference of every byte is folded together.
        let diff = mac(k, &bytes[..end])
            .iter()
            .zip(&bytes[end..])
            .fold(0, |d, (x, y)| d | (x ^ y));
        if diff != 0 {
            return Err(Reason::Mac);
        }
        let mut r = Reader(&bytes[PREFIX..end]);
        let msg = match h.kind {
            1 => {
                let n = r.int()?;
                let mut list = vec![];
                while !r.0.is_empty() {
                    let len = r.int()? as usize;
                    if len < RECORD_MIN {
                        return Err(Reason::Format);
                    }
                    list.push(r.take(len)?.to_vec())
                }
                if list.is_empty() {
                    return Err(Reason::Format);
                }
                Rec(n, list)
            }
            2 => {
                let n = r.int()?;
                let h = r.array()?;
                let len = r.int()?;
                let off = r.int()?;
                if len as usize > MAX_RECORD
                    || off >= len
                    || r.0.is_empty()
                    || r.0.len() > (len - off) as usize
                {
                    return Err(Reason::Format);
                }
                Frag(n, h, len, off, r.take(r.0.len())?.to_vec())
            }
            SYNC => {
                let n = r.int()?;
                let q = r.int()?;
                let flag = |r: &mut Reader| match r.byte()? {
                    x @ 0..=1 => Ok(x == 1),
                    _ => Err(Reason::Format),
                };
                let op = match r.byte()? {
                    1 => Op::Open(r.long()?, r.array()?, flag(&mut r)?),
                    2 => {
                        let v = vertex(&mut r)?;
                        let k = r.byte()? as usize;
                        let after = r.take(k)?.to_vec();
                        if !after.is_empty() && !segment(&v, &after) {
                            return Err(Reason::Format);
                        }
                        Op::Desc(v, after)
                    }
                    3 => {
                        let v = vertex(&mut r)?;
                        if v.is_empty() {
                            return Err(Reason::Format);
                        }
                        Op::Want(v, flag(&mut r)?)
                    }
                    4 => Op::Root(r.long()?, r.array()?, flag(&mut r)?),
                    5 => {
                        let more = flag(&mut r)?;
                        let own = flag(&mut r)?.then(|| Ok((r.long()?, r.array()?)));
                        let own = own.transpose()?;
                        let mut list: Vec<(Vec<u8>, Id)> = vec![];
                        while !r.0.is_empty() {
                            let k = r.byte()? as usize;
                            let seg = r.take(k)?.to_vec();
                            if !(seg.len() == 16 || level(&seg))
                                || list.last().is_some_and(|(x, _)| *x >= seg)
                            {
                                return Err(Reason::Format);
                            }
                            list.push((seg, r.array()?))
                        }
                        if more && list.is_empty() {
                            return Err(Reason::Format);
                        }
                        Op::Node(more, own, list)
                    }
                    6 => {
                        let mut list: Vec<(String, u64, Id)> = vec![];
                        while !r.0.is_empty() {
                            let rel = r.string()?;
                            if levels(rel.as_bytes()).is_none()
                                || list.last().is_some_and(|(x, ..)| x.as_str() >= rel)
                            {
                                return Err(Reason::Format);
                            }
                            list.push((rel.into(), r.long()?, r.array()?))
                        }
                        Op::Flat(list)
                    }
                    7 => Op::Done,
                    _ => return Err(Reason::Format),
                };
                if n == 0 || (q == 0) != op.query() {
                    return Err(Reason::Format);
                }
                Sync(n, q, op)
            }
            3 => {
                let mut v = vec![];
                while r.0.len() > 2 {
                    let n = r.int()?;
                    let k = r.short()?;
                    if k == 0 || n == 0 || n.checked_add(k as u32 - 1).is_none() {
                        return Err(Reason::Format);
                    }
                    v.push((n, k))
                }
                let c = r.short()?;
                if c as usize > INPUT_QUEUE {
                    return Err(Reason::Format);
                }
                Ack(v, c)
            }
            RESP => Resp(r.array()?, r.array()?),
            CONF => Conf(r.array()?, r.array()?),
            _ => return Err(Reason::Format),
        };
        if !r.0.is_empty() || matches!(msg, Rec(0, ..) | Frag(0, ..)) {
            return Err(Reason::Format);
        }
        Ok(msg)
    }
    /// [`Msg::head`] and [`Msg::open`] with the key `key` gives for the head.
    pub fn parse(
        bytes: &[u8],
        mtu: usize,
        key: impl FnOnce(&Head) -> Check<Option<Key>>,
    ) -> Check<(Head, Self)> {
        let h = Self::head(bytes, mtu)?;
        let k = key(&h)?;
        Ok((h, Self::open(bytes, &h, k.as_ref())?))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use Msg::*;
    const K: Key = [5; 32];
    const T: Tag = [1, 2, 3, 4];
    fn all(a: Id) -> Vec<Msg> {
        vec![
            Rec(1, vec![vec![0; RECORD_MIN]]),
            Frag(2, a, 17, 1, vec![1]),
            Ack(vec![(2, 1)], 3),
            Sync(3, 0, Op::Open(5, a, true)),
            Sync(4, 0, Op::Desc(vec![], a.to_vec())),
            Sync(
                5,
                0,
                Op::Desc(
                    vec![a.to_vec(), b"x".to_vec(), b"y".to_vec()],
                    b"z".to_vec(),
                ),
            ),
            Sync(6, 0, Op::Want(vec![a.to_vec()], true)),
            Sync(7, 3, Op::Root(5, a, false)),
            Sync(
                8,
                4,
                Op::Node(
                    true,
                    Some((9, a)),
                    vec![(b"a".to_vec(), a), (b"b".to_vec(), a)],
                ),
            ),
            Sync(9, 4, Op::Node(false, None, vec![])),
            Sync(
                10,
                5,
                Op::Flat(vec![(String::new(), 1, a), ("x/y".into(), 2, a)]),
            ),
            Sync(11, 6, Op::Done),
            Resp([3; 16], [4; 16]),
            Conf([3; 16], [4; 16]),
        ]
    }
    fn parse(b: &[u8], key: Option<Key>) -> Check<(Head, Msg)> {
        Msg::parse(b, 1200, |_| Ok(key))
    }
    #[test]
    fn round_trip() {
        let a = [7; 16];
        for msg in all(a) {
            let b = msg.encode(a, T, 9, &K);
            assert_eq!(b.len(), msg.encode(a, T, 9, &[0; 32]).len());
            let (h, m) = parse(&b, Some(K)).unwrap();
            assert_eq!(m, msg);
            assert_eq!((h.kind, h.sender), (b[1], a));
            let open = matches!(msg, Resp(..));
            assert_eq!(h.tag, if open { [0; 4] } else { T });
            assert_eq!(h.counter, if open { 0 } else { 9 });
            assert!(Msg::parse(&b, b.len() - 1, |_| Ok(Some(K))).is_err())
        }
        let b = Init([6; 16]).encode(a, T, 9, &K);
        let (h, m) = parse(&b, None).unwrap();
        assert_eq!(
            (h.kind, h.tag, h.counter, m),
            (INIT, [0; 4], 0, Init([6; 16]))
        );
        assert_eq!(b.len(), HANDSHAKE);
        assert_eq!(b.len(), 78);
        for msg in [Resp([1; 16], [2; 16]), Conf([1; 16], [2; 16])] {
            assert_eq!(msg.encode(a, T, 9, &K).len(), HANDSHAKE);
        }
        let open = Sync(1, 0, Op::Open(1, a, false));
        assert_eq!(open.encode(a, T, 9, &K).len(), SYNC_HEADER + 25);
    }
    #[test]
    fn any_flipped_bit_fails_the_mac() {
        let a = [7; 16];
        for msg in all(a) {
            let b = msg.encode(a, T, 9, &K);
            // The type byte selects the parser, the sender selects the key.
            for i in (0..b.len() * 8).filter(|i| !(8..16).contains(i)) {
                let mut x = b.clone();
                x[i / 8] ^= 1 << (i % 8);
                let r = Msg::parse(&x, 1200, |h| {
                    if h.sender == a {
                        Ok(Some(K))
                    } else {
                        Err(Reason::Member)
                    }
                });
                assert!(
                    matches!(
                        r,
                        Err(Reason::Mac | Reason::Member | Reason::Version | Reason::Format)
                    ),
                    "bit {i}: {r:?}"
                );
                if i >= 18 * 8 && !(matches!(msg, Resp(..)) && i < PREFIX * 8) {
                    assert_eq!(r, Err(Reason::Mac), "bit {i}");
                }
            }
        }
    }
    #[test]
    fn a_wrong_key_fails_the_mac() {
        let a = [7; 16];
        let b = Ack(vec![], 1).encode(a, T, 9, &K);
        assert_eq!(parse(&b, Some([6; 32])), Err(Reason::Mac));
        assert_eq!(parse(&b, None), Err(Reason::Mac));
        let mut short = b.clone();
        short.truncate(PREFIX + 3);
        assert_eq!(parse(&short, Some(K)), Err(Reason::Format));
    }
    /// INIT, RESP and CONF have one size and fixed fields; anything else
    /// is `format` before a key is looked up.
    #[test]
    fn handshake_fields_are_fixed() {
        let a = [7; 16];
        let never = |_: &Head| -> Check<Option<Key>> { panic!("no key before the head") };
        for msg in [
            Init([1; 16]),
            Resp([1; 16], [2; 16]),
            Conf([1; 16], [2; 16]),
        ] {
            let b = msg.encode(a, T, 9, &K);
            let mut long = b.clone();
            long.push(0);
            assert_eq!(Msg::parse(&long, 1200, never), Err(Reason::Format));
            assert_eq!(
                Msg::parse(&b[..b.len() - 1], 1200, never),
                Err(Reason::Format)
            );
        }
        let init = Init([1; 16]).encode(a, T, 9, &K);
        for i in (18..PREFIX).chain(PREFIX + 16..HANDSHAKE) {
            let mut x = init.clone();
            x[i] ^= 1;
            assert_eq!(Msg::parse(&x, 1200, never), Err(Reason::Format), "{i}");
        }
        let resp = Resp([1; 16], [2; 16]).encode(a, T, 9, &K);
        for i in 18..PREFIX {
            let mut x = resp.clone();
            x[i] ^= 1;
            assert_eq!(Msg::parse(&x, 1200, never), Err(Reason::Format), "{i}");
        }
        // A CONF and every type of a session need a counter.
        for msg in all(a).into_iter().filter(|m| !matches!(m, Resp(..))) {
            let b = msg.encode(a, T, 0, &K);
            assert_eq!(Msg::parse(&b, 1200, never), Err(Reason::Format));
        }
        for kind in [0, 11, 255] {
            let mut x = init.clone();
            x[1] = kind;
            assert_eq!(Msg::parse(&x, 1200, never), Err(Reason::Format));
        }
    }
    /// The SYNC body rules of PROTOCOL.md, Sync frames: all `format`.
    #[test]
    fn sync_frame_rules() {
        let a = [7; 16];
        let v = |l: &[&[u8]]| l.iter().map(|x| x.to_vec()).collect::<Path>();
        let bad = [
            Sync(0, 0, Op::Open(1, a, false)),
            Sync(1, 1, Op::Open(1, a, false)),
            Sync(1, 0, Op::Done),
            Sync(1, 0, Op::Want(vec![], false)),
            Sync(1, 2, Op::Node(true, None, vec![])),
            Sync(
                1,
                2,
                Op::Node(false, None, vec![(b"b".to_vec(), a), (b"a".to_vec(), a)]),
            ),
            Sync(1, 2, Op::Node(false, None, vec![(b"a b".to_vec(), a)])),
            Sync(1, 2, Op::Flat(vec![("b".into(), 1, a), ("a".into(), 1, a)])),
            Sync(1, 2, Op::Flat(vec![("a//b".into(), 1, a)])),
            Sync(1, 0, Op::Desc(vec![], b"short".to_vec())),
            Sync(1, 0, Op::Desc(v(&[&a, b"x"]), a.to_vec())),
            Sync(1, 0, Op::Desc(v(&[&a, b"a b"]), vec![])),
            Sync(1, 0, Op::Desc(v(&[&a[..8]]), vec![])),
            Sync(1, 0, Op::Want(v(&[&a, &[b'x'; 65]]), false)),
        ];
        for m in bad {
            let b = m.encode(a, T, 9, &K);
            assert_eq!(
                parse(&b, Some(K)).map(|x| x.1),
                Err(Reason::Format),
                "{m:?}"
            );
        }
        let deep: Vec<&[u8]> = std::iter::once(&a[..]).chain([&b"l"[..]; 18]).collect();
        let ok = Sync(1, 0, Op::Want(v(&deep), true));
        assert!(parse(&ok.encode(a, T, 9, &K), Some(K)).is_ok());
        let deep: Vec<&[u8]> = std::iter::once(&a[..]).chain([&b"l"[..]; 19]).collect();
        let b = Sync(1, 0, Op::Want(v(&deep), true)).encode(a, T, 9, &K);
        assert_eq!(parse(&b, Some(K)).map(|x| x.1), Err(Reason::Format));
        // An unknown op, a flag of 2, trailing bytes.
        let reseal = |mut b: Vec<u8>| {
            let end = b.len() - MAC;
            let m = mac(&K, &b[..end]);
            b[end..].copy_from_slice(&m);
            b
        };
        let want = Sync(1, 0, Op::Want(vec![a.to_vec()], true)).encode(a, T, 9, &K);
        let end = want.len() - MAC;
        for change in [
            |b: &mut Vec<u8>, end: usize| b[end - 1] = 2,
            |b: &mut Vec<u8>, _: usize| b[PREFIX + 8] = 8,
            |b: &mut Vec<u8>, end: usize| b.insert(end, 0),
        ] {
            let mut b = want.clone();
            change(&mut b, end);
            assert_eq!(parse(&reseal(b), Some(K)).map(|x| x.1), Err(Reason::Format));
        }
        // Types 5 to 7 are unused.
        for kind in 5..=7 {
            let mut b = want.clone();
            b[1] = kind;
            assert_eq!(parse(&reseal(b), Some(K)).map(|x| x.1), Err(Reason::Format));
        }
    }
    proptest::proptest! {
        #[test]
        fn fuzz(mut b in proptest::collection::vec(proptest::prelude::any::<u8>(), 2..2048), valid in proptest::prelude::any::<bool>()) {
            b[0] = 1;
            b[1] = b[1] % 10 + 1;
            if valid && b[1] != INIT && b.len() >= HEADER {
                // A valid MAC over a random body reaches the body parser.
                let end = b.len() - MAC;
                let m = mac(&K, &b[..end]);
                b[end..].copy_from_slice(&m);
                proptest::prop_assert_ne!(parse(&b, Some(K)), Err(Reason::Mac));
            }
            let _ = parse(&b, Some(K));
            let _ = parse(&b, None);
        }
        /// Every field of a handshake datagram changed: a valid one parses
        /// to what was sent, anything else fails.
        #[test]
        fn forged_handshakes(kind in 8u8..=10, i in 0usize..HANDSHAKE, x in 1u8..=255) {
            let a = [7; 16];
            let msg = match kind {
                INIT => Init([1; 16]),
                RESP => Resp([1; 16], [2; 16]),
                _ => Conf([1; 16], [2; 16]),
            };
            let mut b = msg.encode(a, T, 9, &K);
            b[i] ^= x;
            let r = parse(&b, Some(K));
            if kind == INIT && (PREFIX..PREFIX + 16).contains(&i) {
                // The nonce is not authenticated: any value is an INIT.
                let mut n = [1; 16];
                n[i - PREFIX] ^= x;
                proptest::prop_assert_eq!(r.map(|(_, m)| m), Ok(Init(n)));
            } else if kind == INIT && (2..18).contains(&i) {
                proptest::prop_assert!(r.is_ok());
            } else {
                proptest::prop_assert!(r.is_err(), "{:?}", r);
            }
        }
    }
}
