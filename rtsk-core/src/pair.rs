//! Directional keys that authenticate datagrams between members.
//!
//! Each pair of members shares an X25519 secret computed from their
//! manifest Ed25519 keys (the own secret scalar times the peer's public key
//! in Montgomery form), so no extra keys are needed. The static pair key of
//! each direction, bound to both IDs, authenticates only RESP; a session
//! key also binds the nonces both sides contributed to the session
//! ([`crate::session`]), so nothing of one session is valid in another.
//! The keys authenticate, they do not encrypt: every member holds the
//! whole base anyway.
use crate::{id::*, wire::Nonce};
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
/// Static key for datagrams from `from` to `to`.
pub fn key(shared: &[u8; 32], from: Id, to: Id) -> Key {
    let mut h = blake3::Hasher::new_derive_key("rtsk-pair-v1");
    h.update(shared).update(&from).update(&to);
    *h.finalize().as_bytes()
}
/// Session key for datagrams from `from` to `to`, where each side
/// contributed its nonce to the session.
pub fn session_key(
    shared: &[u8; 32],
    from: Id,
    to: Id,
    nonce_from: &Nonce,
    nonce_to: &Nonce,
) -> Key {
    let mut h = blake3::Hasher::new_derive_key("rtsk-session-v1");
    h.update(shared)
        .update(&from)
        .update(&to)
        .update(nonce_from)
        .update(nonce_to);
    *h.finalize().as_bytes()
}
struct Entry {
    public: String,
    shared: [u8; 32],
    send: Key,
    recv: Key,
}
/// Keys of the own node with every current member, rebuilt on manifest
/// change; unchanged members keep their keys without a new X25519. A
/// removed member's key goes at once.
#[derive(Default)]
pub struct Keys {
    me: Id,
    map: BTreeMap<Id, Entry>,
}
impl Keys {
    /// Keys with `members`; keys of others are dropped.
    pub fn rebuild<'a>(&mut self, own: &SigningKey, members: impl Iterator<Item = (Id, &'a str)>) {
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
                    shared: s,
                    send: key(&s, me, a),
                    recv: key(&s, a, me),
                },
            );
        }
    }
    /// Session keys with `a`, to it and from it, for the nonce this node
    /// contributed and the one `a` contributed.
    pub fn session(&self, a: &Id, own: &Nonce, peer: &Nonce) -> Option<(Key, Key)> {
        let e = self.map.get(a)?;
        Some((
            session_key(&e.shared, self.me, *a, own, peer),
            session_key(&e.shared, *a, self.me, peer, own),
        ))
    }
    /// Static key for datagrams to `a`.
    pub fn send(&self, a: &Id) -> Option<&Key> {
        self.map.get(a).map(|e| &e.send)
    }
    /// Static key for datagrams from `a`.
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
        x.rebuild(&ka, [(a, pa.as_str()), (b, pb.as_str())].into_iter());
        y.rebuild(&kb, [(a, pa.as_str()), (b, pb.as_str())].into_iter());
        assert_eq!(x.send(&b), y.recv(&a));
        assert_eq!(x.recv(&b), y.send(&a));
        assert_ne!(x.send(&b), x.recv(&b));
        assert!(x.send(&a).is_none());
        // Session keys: both sides agree, directions and nonces differ.
        let (na, nb) = ([1; 16], [2; 16]);
        let (xs, xr) = x.session(&b, &na, &nb).unwrap();
        assert_eq!(y.session(&a, &nb, &na), Some((xr, xs)));
        assert_ne!(xs, xr);
        assert_ne!(Some(&xs), x.send(&b));
        assert_ne!(x.session(&b, &na, &[3; 16]).unwrap().0, xs);
        assert!(x.session(&a, &na, &nb).is_none());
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
        k.rebuild(&ka, [(id(&weak), hex(&weak).as_str())].into_iter());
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
        );
        let old = *k.send(&c).unwrap();
        let kept = (*k.send(&d).unwrap(), *k.recv(&d).unwrap());
        k.rebuild(
            &ka,
            [(a, pa.as_str()), (c, pb.as_str()), (d, pd.as_str())].into_iter(),
        );
        assert!(k.send(&b).is_none());
        assert_ne!(k.send(&c), Some(&old));
        assert_eq!((*k.send(&d).unwrap(), *k.recv(&d).unwrap()), kept);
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
        let mut h = blake3::Hasher::new_derive_key("rtsk-session-v1");
        h.update(&s)
            .update(&a)
            .update(&b)
            .update(&[1; 16])
            .update(&[2; 16]);
        assert_eq!(
            session_key(&s, a, b, &[1; 16], &[2; 16]),
            *h.finalize().as_bytes()
        );
        assert_ne!(
            session_key(&s, a, b, &[1; 16], &[2; 16]),
            session_key(&s, a, b, &[2; 16], &[1; 16])
        );
    }
}
