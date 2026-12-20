//! Directional pair keys that authenticate datagrams between members.
//!
//! Each pair of members shares an X25519 secret computed from their
//! manifest Ed25519 keys (the own secret scalar times the peer's public key
//! in Montgomery form), so no handshake and no extra keys are needed. Each
//! direction gets its own key, bound to both IDs. The keys authenticate,
//! they do not encrypt: every member holds the whole base anyway.
use crate::id::*;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::BTreeMap;
pub type Key = [u8; 32];
/// The X25519 secret of `own` and `peer`, or None for a weak peer key.
pub fn shared(own: &SigningKey, peer: &VerifyingKey) -> Option<[u8; 32]> {
    if peer.is_weak() {
        return None;
    }
    let s = peer
        .to_montgomery()
        .mul_clamped(own.to_scalar_bytes())
        .to_bytes();
    (s != [0; 32]).then_some(s)
}
/// Key for datagrams from `from` to `to`.
pub fn key(shared: &[u8; 32], from: Id, to: Id) -> Key {
    let mut h = blake3::Hasher::new_derive_key("rtsk-pair-v1");
    h.update(shared).update(&from).update(&to);
    *h.finalize().as_bytes()
}
struct Entry {
    public: String,
    send: Key,
    recv: Key,
}
/// Keys of the own node with every current member, rebuilt on manifest
/// change; unchanged members keep their keys without a new X25519. A
/// removed member's key may be kept a while: it carries the news of the
/// removal, which only the old key can authenticate to that member.
#[derive(Default)]
pub struct Keys {
    me: Id,
    map: BTreeMap<Id, Entry>,
}
impl Keys {
    /// Keys with `members`; keys of others are dropped unless `keep` names them.
    pub fn rebuild<'a>(
        &mut self,
        own: &SigningKey,
        members: impl Iterator<Item = (Id, &'a str)>,
        keep: impl Fn(&Id) -> bool,
    ) {
        let me = id(own.verifying_key().as_bytes());
        let mut old = std::mem::take(&mut self.map);
        if self.me != me {
            old.clear();
            self.me = me;
        }
        for (a, public) in members {
            if a == me {
                continue;
            }
            if let Some(e) = old.remove(&a).filter(|e| e.public == public) {
                self.map.insert(a, e);
                continue;
            }
            let Some(s) = unhex(public)
                .ok()
                .and_then(|b| VerifyingKey::from_bytes(&b).ok())
                .and_then(|v| shared(own, &v))
            else {
                continue;
            };
            self.map.insert(
                a,
                Entry {
                    public: public.into(),
                    send: key(&s, me, a),
                    recv: key(&s, a, me),
                },
            );
        }
        self.map.extend(old.into_iter().filter(|(a, _)| keep(a)));
    }
    /// Key for datagrams to `a`.
    pub fn send(&self, a: &Id) -> Option<&Key> {
        self.map.get(a).map(|e| &e.send)
    }
    /// Key for datagrams from `a`.
    pub fn recv(&self, a: &Id) -> Option<&Key> {
        self.map.get(a).map(|e| &e.recv)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn member(seed: u8) -> (SigningKey, Id, String) {
        let k = SigningKey::from_bytes(&[seed; 32]);
        let p = k.verifying_key();
        (k.clone(), id(p.as_bytes()), hex(p.as_bytes()))
    }
    #[test]
    fn both_sides_agree_and_directions_differ() {
        let (ka, a, pa) = member(1);
        let (kb, b, pb) = member(2);
        let (mut x, mut y) = (Keys::default(), Keys::default());
        x.rebuild(
            &ka,
            [(a, pa.as_str()), (b, pb.as_str())].into_iter(),
            |_| false,
        );
        y.rebuild(
            &kb,
            [(a, pa.as_str()), (b, pb.as_str())].into_iter(),
            |_| false,
        );
        assert_eq!(x.send(&b), y.recv(&a));
        assert_eq!(x.recv(&b), y.send(&a));
        assert_ne!(x.send(&b), x.recv(&b));
        assert!(x.send(&a).is_none());
    }
    #[test]
    fn a_weak_key_is_refused() {
        let (ka, ..) = member(1);
        // The identity point: a small-order Ed25519 public key.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let v = VerifyingKey::from_bytes(&weak).unwrap();
        assert!(shared(&ka, &v).is_none());
        let mut k = Keys::default();
        k.rebuild(&ka, [(id(&weak), hex(&weak).as_str())].into_iter(), |_| {
            false
        });
        assert!(k.send(&id(&weak)).is_none());
    }
    #[test]
    fn a_manifest_change_drops_removed_and_changed_keys() {
        let (ka, a, pa) = member(1);
        let (_, b, pb) = member(2);
        let (_, c, pc) = member(3);
        let (_, d, pd) = member(4);
        let mut k = Keys::default();
        k.rebuild(
            &ka,
            [
                (a, pa.as_str()),
                (b, pb.as_str()),
                (c, pc.as_str()),
                (d, pd.as_str()),
            ]
            .into_iter(),
            |_| false,
        );
        let old = *k.send(&c).unwrap();
        let kept = (*k.send(&d).unwrap(), *k.recv(&d).unwrap());
        k.rebuild(
            &ka,
            [(a, pa.as_str()), (c, pb.as_str()), (d, pd.as_str())].into_iter(),
            |_| false,
        );
        assert!(k.send(&b).is_none());
        assert_ne!(k.send(&c), Some(&old));
        assert_eq!((*k.send(&d).unwrap(), *k.recv(&d).unwrap()), kept);
    }
    #[test]
    fn a_kept_removed_member_keeps_its_keys() {
        let (ka, a, pa) = member(1);
        let (_, b, pb) = member(2);
        let (_, c, pc) = member(3);
        let mut k = Keys::default();
        let all = [(a, pa.as_str()), (b, pb.as_str()), (c, pc.as_str())];
        k.rebuild(&ka, all.into_iter(), |_| false);
        let kept = (*k.send(&b).unwrap(), *k.recv(&b).unwrap());
        k.rebuild(&ka, [(a, pa.as_str())].into_iter(), |x| *x == b);
        assert_eq!((*k.send(&b).unwrap(), *k.recv(&b).unwrap()), kept);
        assert!(k.send(&c).is_none());
        k.rebuild(&ka, [(a, pa.as_str())].into_iter(), |_| false);
        assert!(k.send(&b).is_none());
    }
    #[test]
    fn known_answer() {
        let (ka, a, _) = member(1);
        let (kb, b, _) = member(2);
        let s = shared(&ka, &kb.verifying_key()).unwrap();
        assert_eq!(
            hex(&key(&s, a, b)),
            "eafb7d47aa5b49f12d28643767e556249997d18815e867aeb7e8e24e0966b084"
        );
    }
}
