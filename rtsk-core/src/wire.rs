//! UDP payloads. Fixed-width fields have network byte order.
//!
//! Every datagram but HELLO ends with a MAC under the directional pair key
//! of sender and receiver ([`crate::pair`]), so the source address does not
//! identify a peer. HELLO carries no MAC and is always empty: it only asks
//! for contact, so nothing unauthenticated can carry state (D-15, D-16).
use crate::{consts::*, id::*, pair::Key, record::*};
/// proto, type, sender, epoch and counter.
pub const PREFIX: usize = 30;
pub const MAC: usize = 16;
/// Bytes of an authenticated datagram outside its body.
pub const HEADER: usize = PREFIX + MAC;
pub const FRAG_HEADER: usize = HEADER + 32;
pub const HELLO: u8 = 8;
/// The sender, its epoch and the datagram counter (zero for HELLO).
pub type Head = (Id, u32, u64);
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
    /// An unauthenticated request for contact, without a body.
    Hello,
}
impl Msg {
    pub fn number(&self) -> Option<u32> {
        match self {
            Self::Rec(n, ..) | Self::Frag(n, ..) | Self::Done(n, ..) => Some(*n),
            _ => None,
        }
    }
    /// The datagram from `a` with `counter`, authenticated by `key`, the
    /// pair key from `a` to the receiver. HELLO ignores counter and key.
    pub fn encode(&self, a: Id, epoch: u32, counter: u64, key: &Key) -> Vec<u8> {
        let hello = matches!(self, Self::Hello);
        let mut b = vec![PROTO, 0];
        b.extend(a);
        b.extend(epoch.to_be_bytes());
        b.extend(if hello { 0 } else { counter }.to_be_bytes());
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
            Hello => HELLO,
        };
        if !hello {
            let m = mac(key, &b);
            b.extend(m)
        }
        b
    }
    /// Parse a datagram of at most `mtu` bytes. `key` gives the pair key
    /// from a sender to this node: an unknown sender is `member`, a wrong
    /// MAC `mac`, both before the body is read.
    pub fn parse(
        bytes: &[u8],
        mtu: usize,
        key: impl FnOnce(&Id) -> Option<Key>,
    ) -> Check<(Head, Self)> {
        if bytes.len() > mtu.min(MTU_MAX) {
            return Err("format");
        }
        let mut r = Reader(bytes);
        if r.byte()? != PROTO {
            return Err("version");
        }
        let kind = r.byte()?;
        let sender = r.array()?;
        let epoch = r.int()?;
        let counter = r.long()?;
        use Msg::*;
        if kind == HELLO {
            // Anything in a HELLO would be unauthenticated state (D-16).
            if counter != 0 || !r.0.is_empty() {
                return Err("format");
            }
            return Ok(((sender, epoch, 0), Hello));
        }
        if !(1..HELLO).contains(&kind) {
            return Err("format");
        }
        let k = key(&sender).ok_or("member")?;
        let Some(end) = bytes.len().checked_sub(MAC).filter(|n| *n >= PREFIX) else {
            return Err("format");
        };
        // Constant time: the difference of every byte is folded together.
        let diff = mac(&k, &bytes[..end])
            .iter()
            .zip(&bytes[end..])
            .fold(0, |d, (x, y)| d | (x ^ y));
        if diff != 0 {
            return Err("mac");
        }
        r.0 = &bytes[PREFIX..end];
        let msg = match kind {
            1 => {
                let n = r.int()?;
                let w = r.int()?;
                let mut list = vec![];
                while !r.0.is_empty() {
                    let len = r.int()? as usize;
                    if len < 114 {
                        return Err("format");
                    }
                    list.push(r.take(len)?.to_vec())
                }
                if list.is_empty() {
                    return Err("format");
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
                    return Err("format");
                }
                Frag(n, w, h, len, off, r.take(r.0.len())?.to_vec())
            }
            3 => {
                let mut v = vec![];
                while r.0.len() > 2 {
                    let n = r.int()?;
                    let k = r.short()?;
                    if k == 0 || n == 0 || n.checked_add(k as u32 - 1).is_none() {
                        return Err("format");
                    }
                    v.push((n, k))
                }
                let c = r.short()?;
                if c as usize > INPUT_QUEUE {
                    return Err("format");
                }
                Ack(v, c)
            }
            4 => Sum(r.array()?),
            5 => {
                let i = r.byte()?;
                let n = r.byte()?;
                if i >= n {
                    return Err("format");
                }
                let mut v = vec![];
                while !r.0.is_empty() {
                    v.push((r.array()?, r.long()?))
                }
                Full(i, n, v)
            }
            6 => Want(r.int()?, r.array()?, r.long()?),
            7 => Done(r.int()?, r.int()?, r.array()?, r.long()?, r.long()?),
            _ => return Err("format"),
        };
        if !r.0.is_empty() || matches!(msg, Want(0, ..) | Done(0, ..) | Done(_, 0, ..)) {
            return Err("format");
        }
        if matches!(msg,Done(_,_,_,f,t) if f>t) || matches!(msg, Rec(0, ..) | Frag(0, ..)) {
            return Err("format");
        }
        Ok(((sender, epoch, counter), msg))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use Msg::*;
    const K: Key = [5; 32];
    fn all(a: Id) -> Vec<Msg> {
        vec![
            Rec(1, 0, vec![vec![0; 114]]),
            Frag(2, 1, a, 17, 1, vec![1]),
            Ack(vec![(2, 1)], 3),
            Sum(a),
            Full(0, 1, vec![(a, 99)]),
            Want(7, a, 99),
            Done(8, 7, a, 99, 111),
        ]
    }
    #[test]
    fn round_trip() {
        let a = [7; 16];
        for msg in all(a) {
            let b = msg.encode(a, 6, 9, &K);
            assert_eq!(b.len(), msg.encode(a, 6, 9, &[0; 32]).len());
            assert_eq!(Msg::parse(&b, 1200, |_| Some(K)), Ok(((a, 6, 9), msg)));
            assert!(Msg::parse(&b, b.len() - 1, |_| Some(K)).is_err())
        }
        let b = Hello.encode(a, 6, 9, &K);
        let none = |_: &Id| -> Option<Key> { panic!("HELLO needs no key") };
        assert_eq!(Msg::parse(&b, 1200, none), Ok(((a, 6, 0), Hello)));
        assert_eq!(b.len(), PREFIX);
        assert_eq!(Sum(a).encode(a, 6, 9, &K).len(), HEADER + 16);
    }
    #[test]
    fn any_flipped_bit_fails_the_mac() {
        let a = [7; 16];
        for msg in all(a) {
            let b = msg.encode(a, 6, 9, &K);
            // The type byte selects the parser, the sender selects the key.
            for i in (0..b.len() * 8).filter(|i| !(8..16).contains(i)) {
                let mut x = b.clone();
                x[i / 8] ^= 1 << (i % 8);
                let r = Msg::parse(&x, 1200, |s| (*s == a).then_some(K));
                assert!(
                    matches!(r, Err("mac" | "member" | "version" | "format")),
                    "bit {i}: {r:?}"
                );
                if i >= 18 * 8 {
                    assert_eq!(r, Err("mac"), "bit {i}");
                }
            }
        }
    }
    #[test]
    fn a_wrong_pair_key_fails_the_mac() {
        let a = [7; 16];
        let b = Sum(a).encode(a, 6, 9, &K);
        assert_eq!(Msg::parse(&b, 1200, |_| Some([6; 32])), Err("mac"));
        assert_eq!(Msg::parse(&b, 1200, |_| None), Err("member"));
        let mut short = b.clone();
        short.truncate(PREFIX + 3);
        assert_eq!(Msg::parse(&short, 1200, |_| Some(K)), Err("format"));
        let mut hello = Hello.encode(a, 6, 0, &K);
        hello[29] = 1;
        assert_eq!(Msg::parse(&hello, 1200, |_| None), Err("format"));
    }
    #[test]
    fn a_hello_with_data_is_refused() {
        // D-16: the former manifest fragment, or any byte after the prefix.
        let a = [7; 16];
        for body in [vec![0], vec![1; 24], vec![2; 600]] {
            let mut b = Hello.encode(a, 6, 0, &K);
            b.extend(&body);
            assert_eq!(Msg::parse(&b, 1200, |_| None), Err("format"));
        }
    }
    proptest::proptest! {
        #[test]
        fn fuzz(mut b in proptest::collection::vec(proptest::prelude::any::<u8>(), 2..2048), valid in proptest::prelude::any::<bool>()) {
            b[0] = 1;
            b[1] = b[1] % 8 + 1;
            if valid && b[1] != HELLO && b.len() >= HEADER {
                // A valid MAC over a random body reaches the body parser.
                let end = b.len() - MAC;
                let m = mac(&K, &b[..end]);
                b[end..].copy_from_slice(&m);
                proptest::prop_assert_ne!(Msg::parse(&b, 2048, |_| Some(K)), Err("mac"));
            }
            let _ = Msg::parse(&b, 2048, |_| Some(K));
        }
    }
}
