//! UDP payloads. Fixed-width fields have network byte order.
//!
//! Every datagram but INIT ends with a MAC: RESP under the static pair key
//! of sender and receiver ([`crate::pair`]), every other type under the key
//! of a session ([`crate::session`]), so the source address does not
//! identify a peer. INIT carries only the sender and a nonce: nothing
//! unauthenticated carries state.
use crate::{consts::*, id::*, pair::Key, record::*};
/// proto, type, sender, session tag and counter.
pub const PREFIX: usize = 30;
pub const MAC: usize = 16;
/// Bytes of an authenticated datagram outside its body.
pub const HEADER: usize = PREFIX + MAC;
pub const FRAG_HEADER: usize = HEADER + 32;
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
#[derive(Debug, PartialEq, Clone)]
pub enum Msg {
    Rec(u32, u32, Vec<Vec<u8>>),
    Frag(u32, u32, Id, u32, u32, Vec<u8>),
    Ack(Vec<(u32, u16)>, u16),
    Sum(Id),
    Full(u8, u8, Vec<(Id, u64)>),
    Want(u32, Id, u64),
    Done(u32, u32, Id, u64, u64),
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
            Self::Rec(n, ..) | Self::Frag(n, ..) | Self::Done(n, ..) => Some(*n),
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
            Rec(n, w, rs) => {
                fields!(n, w);
                for r in rs {
                    fields!((r.len() as u32));
                    b.extend(r)
                }
                1
            }
            Frag(n, w, h, len, off, data) => {
                fields!(n, w);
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
            Sum(h) => {
                b.extend(h);
                4
            }
            Full(i, n, pairs) => {
                fields!(i, n);
                for (a, w) in pairs {
                    b.extend(a);
                    fields!(w);
                }
                5
            }
            Want(w, a, f) => {
                fields!(w);
                b.extend(a);
                fields!(f);
                6
            }
            Done(n, w, a, f, t) => {
                fields!(n, w);
                b.extend(a);
                fields!(f, t);
                7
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
            1..INIT => bytes.len() >= HEADER && h.counter > 0,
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
                let w = r.int()?;
                let mut list = vec![];
                while !r.0.is_empty() {
                    let len = r.int()? as usize;
                    if len < 114 {
                        return Err(Reason::Format);
                    }
                    list.push(r.take(len)?.to_vec())
                }
                if list.is_empty() {
                    return Err(Reason::Format);
                }
                Rec(n, w, list)
            }
            2 => {
                let n = r.int()?;
                let w = r.int()?;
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
                Frag(n, w, h, len, off, r.take(r.0.len())?.to_vec())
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
            4 => Sum(r.array()?),
            5 => {
                let i = r.byte()?;
                let n = r.byte()?;
                if i >= n {
                    return Err(Reason::Format);
                }
                let mut v = vec![];
                while !r.0.is_empty() {
                    v.push((r.array()?, r.long()?))
                }
                Full(i, n, v)
            }
            6 => Want(r.int()?, r.array()?, r.long()?),
            7 => Done(r.int()?, r.int()?, r.array()?, r.long()?, r.long()?),
            RESP => Resp(r.array()?, r.array()?),
            CONF => Conf(r.array()?, r.array()?),
            _ => return Err(Reason::Format),
        };
        if !r.0.is_empty() || matches!(msg, Want(0, ..) | Done(0, ..) | Done(_, 0, ..)) {
            return Err(Reason::Format);
        }
        if matches!(msg,Done(_,_,_,f,t) if f>t) || matches!(msg, Rec(0, ..) | Frag(0, ..)) {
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
            Rec(1, 0, vec![vec![0; 114]]),
            Frag(2, 1, a, 17, 1, vec![1]),
            Ack(vec![(2, 1)], 3),
            Sum(a),
            Full(0, 1, vec![(a, 99)]),
            Want(7, a, 99),
            Done(8, 7, a, 99, 111),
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
        assert_eq!(Sum(a).encode(a, T, 9, &K).len(), HEADER + 16);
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
        let b = Sum(a).encode(a, T, 9, &K);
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
