//! UDP payloads. Fixed-width fields have network byte order.
use crate::{consts::*, id::*, record::*};
pub const HEADER: usize = 22;
pub const FRAG_HEADER: usize = HEADER + 32;
#[derive(Debug, PartialEq, Clone)]
pub enum Msg {
    Rec(u32, u32, Vec<Vec<u8>>),
    Frag(u32, u32, Id, u32, u32, Vec<u8>),
    Ack(Vec<(u32, u16)>, u16),
    Sum(Id),
    Full(u8, u8, Vec<(Id, u64)>),
    Want(u32, Id, u64),
    Done(u32, u32, Id, u64, u64),
}
impl Msg {
    pub fn number(&self) -> Option<u32> {
        match self {
            Self::Rec(n, ..) | Self::Frag(n, ..) | Self::Done(n, ..) => Some(*n),
            _ => None,
        }
    }
    pub fn encode(&self, a: Id, epoch: u32) -> Vec<u8> {
        let mut b = vec![PROTO, 0];
        b.extend(a);
        b.extend(epoch.to_be_bytes());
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
        };
        b
    }
    pub fn parse(bytes: &[u8], mtu: usize) -> Check<(Id, u32, Self)> {
        if bytes.len() > mtu.min(65000) {
            return Err("format");
        }
        let mut r = Reader(bytes);
        if r.byte()? != PROTO {
            return Err("version");
        }
        let kind = r.byte()?;
        let sender = r.array()?;
        let epoch = r.int()?;
        use Msg::*;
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
        if matches!(msg,Done(_,_,_,f,t) if f>t) || matches!(msg,Rec(0,w,_)|Frag(0,w,..) if w!=0) {
            return Err("format");
        }
        Ok((sender, epoch, msg))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use Msg::*;
    #[test]
    fn round_trip() {
        let a = [7; 16];
        for msg in [
            Rec(1, 0, vec![vec![0; 114]]),
            Frag(2, 1, a, 17, 1, vec![1]),
            Ack(vec![(2, 1)], 3),
            Sum(a),
            Full(0, 1, vec![(a, 99)]),
            Want(7, a, 99),
            Done(8, 7, a, 99, 111),
        ] {
            let b = msg.encode(a, 6);
            assert_eq!(Msg::parse(&b, 1200), Ok((a, 6, msg)));
            assert!(Msg::parse(&b, b.len() - 1).is_err())
        }
    }
    proptest::proptest! {#[test]fn fuzz(mut b in proptest::collection::vec(proptest::prelude::any::<u8>(),2..2048)){b[0]=1;b[1]%=8;let _=Msg::parse(&b,2048);}}
}
