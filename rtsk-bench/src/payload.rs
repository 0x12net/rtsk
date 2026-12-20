//! A load value: the subscriber learns from it who published it and when.
//!
//! The format is ASCII: `rtskb <publish time, us UTC> <stand node number> <publish
//! number> ` and the filler `.` up to the needed length. The time is the system clock
//! of the generator at the moment PUBLISH is sent: on the stand all processes are on one machine,
//! the clock is shared, and the subscriber delay is computed without synchronization (stand/README.md).

type Time = u64;

const MAGIC: &str = "rtskb ";

/// A publish tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// Publish time, us UTC.
    pub t: Time,
    /// Number of the stand node the generator published to.
    pub node: u32,
    /// Generator publish number, from 0.
    pub seq: u64,
}

/// A value of length `len` (not shorter than the tag).
pub fn encode(s: Stamp, len: usize) -> Vec<u8> {
    let mut v = format!("{MAGIC}{} {} {} ", s.t, s.node, s.seq).into_bytes();
    if v.len() < len {
        v.resize(len, b'.');
    }
    v
}

pub fn parse(b: &[u8]) -> Option<Stamp> {
    let rest = b.strip_prefix(MAGIC.as_bytes())?;
    let mut it = rest.splitn(4, |&c| c == b' ');
    let mut num = || -> Option<u64> { std::str::from_utf8(it.next()?).ok()?.parse().ok() };
    let t = num()?;
    let node = u32::try_from(num()?).ok()?;
    let seq = num()?;
    it.next()?
        .iter()
        .all(|&b| b == b'.')
        .then_some(Stamp { t, node, seq })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = Stamp {
            t: 1_800_000_000_123,
            node: 17,
            seq: 42,
        };
        for len in [0, 10, 50, 500] {
            let v = encode(s, len);
            assert!(v.len() >= len.max(20));
            assert_eq!(parse(&v), Some(s));
        }
        assert_eq!(parse(b"rtskb 1 2 3 ..x"), None);
        assert_eq!(parse(b"rtskb 1 2 3"), None);
        assert_eq!(parse(b"hello"), None);
        assert_eq!(parse(b"rtskb 1 2"), None);
    }
}
