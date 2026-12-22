use crate::{consts::*, id::*};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::sync::Arc;
/// Defines `Reason` with its stable names; `Reason::ALL` lists every one.
macro_rules! reasons {
    ($($(#[$doc:meta])* $v:ident = $s:literal,)*) => {
        /// Why an input was refused. The name goes into logs, `drop.*`
        /// counters and control replies, so it never changes.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Reason {
            $($(#[$doc])* $v,)*
        }
        impl Reason {
            pub const ALL: &[Reason] = &[$(Reason::$v,)*];
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Reason::$v => $s,)*
                }
            }
        }
    };
}
reasons! {
    /// Malformed bytes or a value outside its limits.
    Format = "format",
    /// An unknown protocol version.
    Version = "version",
    /// A datagram whose MAC does not hold.
    Mac = "mac",
    /// The sender, author or target is not a member, or this node is not one.
    Member = "member",
    /// A datagram counter already seen in its session, or a handshake
    /// datagram that matches no open series or switch.
    Replay = "replay",
    /// A datagram of no current session, or a CONF that loses a crossing
    /// handshake.
    Session = "session",
    /// A message ID outside the receive window.
    Window = "window",
    /// Older than the record or manifest held.
    Stale = "stale",
    /// The same record again.
    Dup = "dup",
    /// A signature that does not verify.
    Sig = "sig",
    /// A lifetime beyond the allowed maximum.
    Future = "future",
    /// A lifetime that has already passed.
    Expired = "expired",
    /// An author's quota or the own sequence reservation is exhausted.
    Quota = "quota",
    /// A manifest that does not parse or does not pass its checks.
    Manifest = "manifest",
    /// A manifest not signed by a trusted root.
    Root = "root",
    /// A sync frame outside a running sync, beyond its limits or that does
    /// not fit its query.
    Sync = "sync",
    /// Reassembly limits exceeded.
    Reassembly = "reassembly",
    /// A snapshot whose checksum does not match.
    Checksum = "checksum",
    /// A snapshot that ends early.
    Truncated = "truncated snapshot",
    /// No sequence numbers left to reserve.
    Exhausted = "sequence exhausted",
    /// The system clock is below the clock floor: the node signs nothing.
    Clock = "clock",
    /// Invalid core settings.
    Config = "config",
    /// The trust file holds no manifest its roots sign.
    NoManifest = "no valid manifest, run rtsk join",
    /// The manifest does not name this node: it stops until `rtsk join`.
    Excluded = "not a member, run rtsk join",
    /// A remote write the target's `accept_to` does not allow.
    Acl = "acl",
}
impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
impl serde::Serialize for Reason {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}
impl From<Reason> for String {
    fn from(r: Reason) -> String {
        r.as_str().into()
    }
}
pub type Check<T> = Result<T, Reason>;
const DOMAIN: &[u8] = b"rtsk-record-v1";
/// The fixed fields and the signature of a record with an empty path.
pub const RECORD_MIN: usize = 106;
#[derive(Clone, Debug)]
pub struct Record {
    pub raw: Arc<[u8]>,
    pub author: Id,
    pub seq: u64,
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
/// The node's own service records: written from the node reserve, outside
/// the topic quota.
pub fn reserved(path: &str) -> bool {
    matches!(path, "_node" | "_sub")
}
pub fn target(s: &str) -> Option<(Id, &str)> {
    let (a, p) = s.strip_prefix("_to/")?.split_once('/')?;
    Some((unhex(a).ok()?, p))
}
pub(crate) struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or(Reason::Format)?;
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
        std::str::from_utf8(self.take(n as usize)?).map_err(|_| Reason::Format)
    }
}
/// Check stored MQTT properties: TLV types 1 to 5, each but User Property
/// at most once, with the MQTT value rules.
pub fn check_props(props: &[u8]) -> Check<()> {
    let mut r = Reader(props);
    let mut seen = 0u8;
    while !r.0.is_empty() {
        let typ = r.byte()?;
        let n = r.short()? as usize;
        let v = r.take(n)?;
        if !(1..=5).contains(&typ) || typ != 5 && seen & (1 << typ) != 0 {
            return Err(Reason::Format);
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
                if pair.string()?.contains(char::from(0))
                    || pair.string()?.contains(char::from(0))
                    || !pair.0.is_empty()
                {
                    return Err(Reason::Format);
                }
            }
            _ => return Err(Reason::Format),
        }
    }
    Ok(())
}
impl Record {
    pub fn sign(key: &SigningKey, seq: u64, w: Write<'_>) -> Check<Self> {
        if w.value.len() > VALUE_MAX || w.props.len() > PROPS_MAX || w.path.len() > 292 {
            return Err(Reason::Format);
        }
        let mut b = vec![1, w.flags];
        b.extend(id(key.verifying_key().as_bytes()));
        for x in [seq, w.expires] {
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
        if b.len() > MAX_RECORD || b.len() < RECORD_MIN {
            return Err(Reason::Format);
        }
        let mut r = Reader(b);
        if r.byte()? != 1 {
            return Err(Reason::Format);
        }
        let flags = r.byte()?;
        let author = r.array()?;
        let seq = r.long()?;
        let expires = r.long()?;
        let p = r.string()?;
        if flags > 3
            || seq == 0
            || !(matches!(p, "_manifest" | "_node" | "_sub")
                || valid_path(p, false)
                || target(p).is_some_and(|(_, t)| valid_path(t, false)))
        {
            return Err(Reason::Format);
        }
        let n = r.int()? as usize;
        if n > VALUE_MAX || flags & 1 != 0 && (flags != 3 || n != 0) {
            return Err(Reason::Format);
        }
        let start = b.len() - r.0.len();
        r.take(n)?;
        let end = start + n;
        let m = r.short()? as usize;
        if m > PROPS_MAX || r.0.len() != m + 64 {
            return Err(Reason::Format);
        }
        check_props(r.take(m)?)?;
        Ok(Self {
            author,
            flags,
            seq,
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
    /// Logs, `drop.*` counters and control replies use these names: they
    /// never change and never collide.
    #[test]
    fn reason_names_are_unique_and_stable() {
        let names: Vec<_> = Reason::ALL.iter().map(|r| r.as_str()).collect();
        assert_eq!(
            names,
            [
                "format",
                "version",
                "mac",
                "member",
                "replay",
                "session",
                "window",
                "stale",
                "dup",
                "sig",
                "future",
                "expired",
                "quota",
                "manifest",
                "root",
                "sync",
                "reassembly",
                "checksum",
                "truncated snapshot",
                "sequence exhausted",
                "clock",
                "config",
                "no valid manifest, run rtsk join",
                "not a member, run rtsk join",
                "acl",
            ]
        );
        let unique: std::collections::BTreeSet<_> = names.iter().collect();
        assert_eq!(unique.len(), names.len());
        for r in Reason::ALL {
            assert_eq!(r.to_string(), r.as_str());
            assert_eq!(serde_json::to_value(r).unwrap(), r.as_str());
        }
    }
    /// Stored properties are MQTT ones only (types 1 to 5); no name is
    /// reserved any more.
    #[test]
    fn properties() {
        let user = |name: &[u8]| {
            let mut v = vec![5, 0, (name.len() + 5) as u8, 0, name.len() as u8];
            v.extend(name);
            v.extend([0, 1, b'v']);
            v
        };
        assert_eq!(check_props(&user(b"rtsk-source")), Ok(()));
        assert_eq!(check_props(&[user(b"a"), user(b"b")].concat()), Ok(()));
        assert_eq!(check_props(&[1, 0, 1, 1]), Ok(()));
        let mut source = vec![6, 0, 24];
        source.extend([1; 24]);
        for bad in [
            &source[..],
            &[1, 0, 1, 2],
            &[1, 0, 1, 1, 1, 0, 1, 0],
            &[7, 0, 0],
            &[4, 0, 2, 1],
        ] {
            assert_eq!(check_props(bad), Err(Reason::Format), "{bad:?}");
        }
    }
    proptest::proptest! {#[test]fn fuzz(b in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)){let _=Record::parse(&b);}}
    #[test]
    fn signed() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let r = Record::sign(
            &key,
            1,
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
