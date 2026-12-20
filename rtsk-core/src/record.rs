use crate::{consts::*, id::*};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::sync::Arc;
pub type Check<T> = Result<T, &'static str>;
const DOMAIN: &[u8] = b"rtsk-record-v1";
#[derive(Clone, Debug)]
pub struct Record {
    pub raw: Arc<[u8]>,
    pub author: Id,
    pub seq: u64,
    pub prev: u64,
    pub expires: u64,
    pub flags: u8,
    pub path: String,
    pub hash: Id,
    start: usize,
    end: usize,
}
pub struct Write<'a> {
    pub path: &'a str,
    pub value: &'a [u8],
    pub props: &'a [u8],
    pub flags: u8,
    pub expires: u64,
}
pub fn valid_path(s: &str, pattern: bool) -> bool {
    !s.starts_with('_')
        && s.len() <= 255
        && s.split('/').count() <= 16
        && s.split('/').enumerate().all(|(i, p)| {
            (pattern && (p == "+" || p == "#" && i + 1 == s.split('/').count()))
                || ((1..=64).contains(&p.len())
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)))
        })
}
pub fn target(s: &str) -> Option<(Id, &str)> {
    let (a, p) = s.strip_prefix("_to/")?.split_once('/')?;
    Some((unhex(a).ok()?, p))
}
pub(crate) struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or("format")?;
        self.0 = b;
        Ok(a)
    }
    pub fn array<const N: usize>(&mut self) -> Check<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn byte(&mut self) -> Check<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn short(&mut self) -> Check<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub fn int(&mut self) -> Check<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub fn long(&mut self) -> Check<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn string(&mut self) -> Check<&'a str> {
        let n = self.short()?;
        std::str::from_utf8(self.take(n as usize)?).map_err(|_| "format")
    }
}
pub fn source(props: &[u8]) -> Check<Option<(Id, u64)>> {
    let mut r = Reader(props);
    let mut source = None;
    let mut seen = 0u8;
    while !r.0.is_empty() {
        let typ = r.byte()?;
        let n = r.short()? as usize;
        let v = r.take(n)?;
        if !(1..=6).contains(&typ) || typ != 5 && seen & (1 << typ) != 0 {
            return Err("format");
        }
        seen |= 1 << typ;
        match typ {
            1 if matches!(v, [0] | [1]) => {}
            2 | 3
                if (typ == 2 || !v.is_empty() && !v.contains(&43) && !v.contains(&35))
                    && std::str::from_utf8(v).is_ok()
                    && !v.contains(&0) => {}
            4 => {}
            5 => {
                let mut pair = Reader(v);
                let name = pair.string()?;
                if name == "rtsk-source" || name.contains(char::from(0)) {
                    return Err("format");
                }
                if pair.string()?.contains(char::from(0)) {
                    return Err("format");
                }
                if !pair.0.is_empty() {
                    return Err("format");
                }
            }
            6 if n == 24 => {
                let mut s = Reader(v);
                source = Some((s.array()?, s.long()?))
            }
            _ => return Err("format"),
        }
    }
    Ok(source)
}
impl Record {
    pub fn sign(key: &SigningKey, seq: u64, prev: u64, w: Write<'_>) -> Check<Self> {
        if w.value.len() > VALUE_MAX || w.props.len() > PROPS_MAX || w.path.len() > 292 {
            return Err("format");
        }
        let mut b = vec![1, w.flags];
        b.extend(id(key.verifying_key().as_bytes()));
        for x in [seq, prev, w.expires] {
            b.extend(x.to_be_bytes())
        }
        b.extend((w.path.len() as u16).to_be_bytes());
        b.extend(w.path.as_bytes());
        b.extend((w.value.len() as u32).to_be_bytes());
        b.extend(w.value);
        b.extend((w.props.len() as u16).to_be_bytes());
        b.extend(w.props);
        b.extend(key.sign(&[DOMAIN, &b].concat()).to_bytes());
        Self::parse(&b)
    }
    pub fn parse(b: &[u8]) -> Check<Self> {
        if b.len() > MAX_RECORD || b.len() < 114 {
            return Err("format");
        }
        let mut r = Reader(b);
        if r.byte()? != 1 {
            return Err("format");
        }
        let flags = r.byte()?;
        let author = r.array()?;
        let seq = r.long()?;
        let prev = r.long()?;
        let expires = r.long()?;
        let p = r.string()?;
        if flags > 3
            || seq <= prev
            || !(matches!(p, "_manifest" | "_node")
                || valid_path(p, false)
                || target(p).is_some_and(|(_, t)| valid_path(t, false)))
        {
            return Err("format");
        }
        let n = r.int()? as usize;
        if n > VALUE_MAX || flags & 1 != 0 && (flags != 3 || n != 0) {
            return Err("format");
        }
        let start = b.len() - r.0.len();
        r.take(n)?;
        let end = start + n;
        let m = r.short()? as usize;
        if m > PROPS_MAX || r.0.len() != m + 64 {
            return Err("format");
        }
        if source(r.take(m)?)?.is_some() && p.starts_with('_') {
            return Err("format");
        }
        Ok(Self {
            author,
            flags,
            seq,
            prev,
            expires,
            path: p.into(),
            raw: b.into(),
            start,
            end,
            hash: hash(b),
        })
    }
    pub fn value(&self) -> &[u8] {
        &self.raw[self.start..self.end]
    }
    pub fn props(&self) -> &[u8] {
        &self.raw[self.end + 2..self.raw.len() - 64]
    }
    pub fn verify(&self, k: &[u8; 32]) -> bool {
        let (b, s) = self.raw.split_at(self.raw.len() - 64);
        id(k) == self.author
            && VerifyingKey::from_bytes(k).is_ok_and(|v| {
                v.verify_strict(
                    &[DOMAIN, b].concat(),
                    &Signature::from_bytes(s.try_into().unwrap()),
                )
                .is_ok()
            })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    proptest::proptest! {#[test]fn fuzz(b in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)){let _=Record::parse(&b);}}
    #[test]
    fn signed() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let r = Record::sign(
            &key,
            1,
            0,
            Write {
                path: "a/b",
                value: b"v",
                props: &[],
                flags: 2,
                expires: 3,
            },
        )
        .unwrap();
        assert!(r.verify(key.verifying_key().as_bytes()));
        assert_eq!(r.value(), b"v");
        for i in 0..r.raw.len() {
            assert!(Record::parse(&r.raw[..i]).is_err())
        }
    }
}
