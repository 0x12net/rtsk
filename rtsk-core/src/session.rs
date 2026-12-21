//! Sessions between members, in memory only.
//!
//! A session is made by a handshake: INIT carries the initiator's nonce,
//! RESP (under the static pair key) the responder's, and CONF, the first
//! datagram under the session key, switches the responder to it. Both
//! nonces enter the keys and the tag, and nonces come from a seed the host
//! draws at every start, so nothing of an earlier session or run is valid
//! in a later one and no replay state needs to survive a restart. A
//! responder keeps nothing per INIT: its responder nonce is derived from
//! the seed, the initiator and its nonce, and the count of switches with
//! that member, so the same INIT gets the same RESP until the responder
//! switches to another session with that member.
use crate::{consts::*, id::*, pair::Key, record::*, wire::*};
/// The tag of the session made of the initiator's and the responder's
/// nonce.
pub fn tag(init: &Nonce, resp: &Nonce) -> Tag {
    let mut h = blake3::Hasher::new();
    h.update(init).update(resp);
    h.finalize().as_bytes()[..4].try_into().unwrap()
}
fn nonce(seed: &[u8; 32], parts: &[&[u8]]) -> Nonce {
    let mut h = blake3::Hasher::new_keyed(seed);
    for p in parts {
        h.update(p);
    }
    h.finalize().as_bytes()[..16].try_into().unwrap()
}
/// The `i`-th initiator nonce of a run.
pub fn initiator_nonce(seed: &[u8; 32], i: u64) -> Nonce {
    nonce(seed, &[b"init", &i.to_be_bytes()])
}
/// The responder nonce for an INIT of `initiator` with `init`, after `c`
/// switches with that member in this run.
pub fn responder_nonce(seed: &[u8; 32], initiator: &Id, init: &Nonce, c: u64) -> Nonce {
    nonce(seed, &[b"resp", initiator, init, &c.to_be_bytes()])
}
/// The current session with one member.
pub struct Session {
    pub tag: Tag,
    send: Key,
    pub recv: Key,
    /// The last own counter.
    counter: u64,
    pub window: Window,
    /// For the initiator: an authenticated datagram of the member arrived
    /// in it. The responder is confirmed when it switches.
    pub confirmed: bool,
    /// The last own want ID.
    wants: u32,
}
impl Session {
    /// The session of `init` and `resp` with keys `(send, recv)`.
    pub fn new(init: &Nonce, resp: &Nonce, (send, recv): (Key, Key), confirmed: bool) -> Self {
        Self {
            tag: tag(init, resp),
            send,
            recv,
            counter: 0,
            window: Window::default(),
            confirmed,
            wants: 0,
        }
    }
    /// The datagram `m` from `own` with the next counter.
    pub fn seal(&mut self, own: Id, m: &Msg) -> Vec<u8> {
        self.counter += 1;
        m.encode(own, self.tag, self.counter, &self.send)
    }
    /// The next own want ID, from one.
    pub fn want_id(&mut self) -> u32 {
        self.wants = self.wants.wrapping_add(1).max(1);
        self.wants
    }
}
/// A handshake this node runs as initiator.
pub struct Series {
    pub nonce: Nonce,
    /// The responder nonce taken from a RESP: the CONF phase.
    pub resp: Option<Nonce>,
    time: u64,
    rto: u64,
    retries: u8,
}
pub enum Step {
    Wait,
    Retry,
    Fail,
}
impl Series {
    pub fn new(nonce: Nonce, now: u64) -> Self {
        Self {
            nonce,
            resp: None,
            time: now,
            rto: RTO_INIT,
            retries: 0,
        }
    }
    /// Move to the CONF phase: its datagram backs off from RTO_INIT again,
    /// the retries count on.
    pub fn confirm(&mut self, resp: Nonce, now: u64) {
        self.resp = Some(resp);
        self.time = now;
        self.rto = RTO_INIT;
    }
    /// Retry the datagram of the current phase, or give up after RETRIES
    /// retries in all.
    pub fn poll(&mut self, now: u64) -> Step {
        if now.saturating_sub(self.time) < self.rto {
            return Step::Wait;
        }
        if self.retries >= RETRIES {
            return Step::Fail;
        }
        self.retries += 1;
        self.time = now;
        self.rto = (self.rto * 2).min(RTO_MAX);
        Step::Retry
    }
}
/// What a node keeps per member: the current session, the number of
/// sessions with it switched to in this run (as responder at a CONF, as
/// initiator at confirmation), an open series.
#[derive(Default)]
pub struct Link {
    pub session: Option<Session>,
    pub switched: u64,
    pub series: Option<Series>,
}
impl Link {
    /// The current session, if it is confirmed.
    pub fn ready(&mut self) -> Option<&mut Session> {
        self.session.as_mut().filter(|s| s.confirmed)
    }
}
/// Replay protection for the datagrams of one session: the highest counter
/// and those seen in the last REPLAY_WINDOW below it (WireGuard style).
pub struct Window {
    top: u64,
    bits: Vec<u64>,
}
impl Default for Window {
    fn default() -> Self {
        Self {
            top: 0,
            bits: vec![0; (REPLAY_WINDOW / 64) as usize],
        }
    }
}
impl Window {
    fn bit(n: u64) -> (usize, u64) {
        let i = n % REPLAY_WINDOW;
        ((i / 64) as usize, 1 << (i % 64))
    }
    /// Record a counter of a datagram with a verified MAC. A counter below
    /// the window or one already seen is `replay`. Returns whether it
    /// raised the highest counter.
    pub fn accept(&mut self, n: u64) -> Check<bool> {
        if n == 0 {
            return Err(Reason::Replay);
        }
        if n > self.top {
            if n - self.top >= REPLAY_WINDOW {
                self.bits.fill(0)
            } else {
                for k in self.top + 1..n {
                    let (i, b) = Self::bit(k);
                    self.bits[i] &= !b
                }
            }
            self.top = n;
            let (i, b) = Self::bit(n);
            self.bits[i] |= b;
            return Ok(true);
        }
        let (i, b) = Self::bit(n);
        if self.top - n >= REPLAY_WINDOW || self.bits[i] & b != 0 {
            return Err(Reason::Replay);
        }
        self.bits[i] |= b;
        Ok(false)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_window() {
        let mut w = Window::default();
        assert_eq!(w.accept(0), Err(Reason::Replay));
        assert_eq!(w.accept(10), Ok(true));
        assert_eq!(w.accept(10), Err(Reason::Replay));
        // Reordering inside the window is accepted once.
        assert_eq!(w.accept(7), Ok(false));
        assert_eq!(w.accept(7), Err(Reason::Replay));
        assert_eq!(w.accept(11), Ok(true));
        assert_eq!(w.accept(9), Ok(false));
        assert_eq!(w.accept(11 + REPLAY_WINDOW - 1), Ok(true));
        assert_eq!(w.accept(10), Err(Reason::Replay));
        assert_eq!(w.accept(11), Err(Reason::Replay));
        assert_eq!(w.accept(12), Ok(false));
        // A jump beyond the window forgets every older counter.
        assert_eq!(w.accept(10 * REPLAY_WINDOW), Ok(true));
        assert_eq!(w.accept(9 * REPLAY_WINDOW + 1), Ok(false));
        assert_eq!(w.accept(9 * REPLAY_WINDOW), Err(Reason::Replay));
        // Counters near the top of u64 do not overflow.
        let mut w = Window::default();
        assert_eq!(w.accept(u64::MAX), Ok(true));
        assert_eq!(w.accept(u64::MAX - 1), Ok(false));
        assert_eq!(w.accept(1), Err(Reason::Replay));
    }
    #[test]
    fn nonces_and_tags() {
        let (s, t) = ([1; 32], [2; 32]);
        assert_ne!(initiator_nonce(&s, 0), initiator_nonce(&s, 1));
        assert_ne!(initiator_nonce(&s, 0), initiator_nonce(&t, 0));
        let i = initiator_nonce(&s, 0);
        let r = responder_nonce(&s, &[3; 16], &i, 0);
        assert_eq!(r, responder_nonce(&s, &[3; 16], &i, 0));
        for other in [
            responder_nonce(&s, &[3; 16], &i, 1),
            responder_nonce(&s, &[4; 16], &i, 0),
            responder_nonce(&t, &[3; 16], &i, 0),
            responder_nonce(&s, &[3; 16], &[0; 16], 0),
        ] {
            assert_ne!(r, other);
        }
        assert_ne!(tag(&i, &r), tag(&r, &i));
        let mut h = blake3::Hasher::new();
        h.update(&i).update(&r);
        assert_eq!(tag(&i, &r), h.finalize().as_bytes()[..4]);
        let mut h = blake3::Hasher::new_keyed(&s);
        h.update(b"init").update(&0u64.to_be_bytes());
        assert_eq!(i, h.finalize().as_bytes()[..16]);
    }
    #[test]
    fn series_backs_off_and_gives_up() {
        let mut s = Series::new([1; 16], 0);
        assert!(matches!(s.poll(RTO_INIT - 1), Step::Wait));
        let mut t = 0;
        let mut rto = RTO_INIT;
        for i in 0..RETRIES {
            t += rto;
            assert!(matches!(s.poll(t), Step::Retry), "{i}");
            rto = (rto * 2).min(RTO_MAX);
            if i == 1 {
                // The CONF phase starts at RTO_INIT; retries count on.
                s.confirm([2; 16], t);
                rto = RTO_INIT;
            }
        }
        assert!(matches!(s.poll(t + rto - 1), Step::Wait));
        assert!(matches!(s.poll(t + rto), Step::Fail));
    }
}
