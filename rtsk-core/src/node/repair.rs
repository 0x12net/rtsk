//! Repair by watermarks: the SUM round, SUMFULL pages and the offers they
//! carry, WANT streams answered by records and a DONE, and the startup
//! window in which a node asks its peers for its own records (D-12).
//!
//! The rest of the node reaches this state only through the methods here:
//! `sum` on a new session, `repair_msg` for SUM, SUMFULL, WANT and DONE, the
//! stream checks of `Repair` for records and fragments of a stream,
//! `repair_tick` and `summaries` on the timer, and the per-member resets
//! when a session or a manifest changes.
use super::Node;
use crate::{consts::*, id::*, record::*, session::Link, wire::*};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Default)]
struct Pages {
    total: u8,
    received: BTreeSet<u8>,
    authors: BTreeSet<Id>,
}
struct Want {
    /// Highest sequence of a verified record of the author in this stream.
    ceiling: u64,
    peer: Id,
    author: Id,
    from: u64,
    last: u64,
    partial: BTreeSet<Id>,
}
pub(super) struct Repair {
    pub(super) sum_due: u64,
    /// Open streams by peer and want ID, which are per session.
    wants: BTreeMap<(Id, u32), Want>,
    /// The own mark at start.
    w0: u64,
    /// Peers that answered the startup WANT for own records (D-12).
    asked: BTreeSet<Id>,
    /// Peers sent the startup WANT; each gets it once per start.
    tried: BTreeSet<Id>,
    /// Own writes chain to the own mark only after the startup window (D-12).
    pub(super) settled: bool,
    pages: BTreeMap<Id, Pages>,
    offers: BTreeMap<Id, BTreeMap<Id, u64>>,
    /// Per (peer, author), the mark of a refused DONE or of an offer whose
    /// WANT went unanswered. That offer is not requested from that peer again.
    refused: BTreeMap<(Id, Id), u64>,
}
impl Repair {
    pub(super) fn new(w0: u64, now: u64) -> Self {
        Self {
            sum_due: now,
            wants: Default::default(),
            w0,
            asked: Default::default(),
            tried: Default::default(),
            settled: false,
            pages: Default::default(),
            offers: Default::default(),
            refused: Default::default(),
        }
    }
    /// A new session with `a`: its streams, pages and offers go.
    pub(super) fn session(&mut self, a: Id) {
        self.wants.retain(|(p, _), _| *p != a);
        self.pages.remove(&a);
        self.offers.remove(&a);
    }
    /// The member `a` went down: also its refused offers go.
    pub(super) fn down(&mut self, a: Id) {
        self.session(a);
        self.up(a)
    }
    /// The member `a` is up again: its refused offers may be asked again.
    pub(super) fn up(&mut self, a: Id) {
        self.refused.retain(|(p, _), _| *p != a);
    }
    /// A new manifest: every stream, page, offer and refusal goes.
    pub(super) fn clear(&mut self) {
        self.wants.clear();
        self.pages.clear();
        self.offers.clear();
        self.refused.clear();
    }
    /// End stream `w` of `peer`, if open.
    pub(super) fn end(&mut self, peer: Id, w: u32) {
        self.wants.remove(&(peer, w));
    }
    /// A record of `author` at `seq` in stream `w` of `peer`.
    pub(super) fn record(&mut self, peer: Id, w: u32, author: Id, seq: u64, now: u64) -> Check<()> {
        let s = self.wants.get_mut(&(peer, w)).ok_or(Reason::Stream)?;
        if s.author != author || seq <= s.from {
            return Err(Reason::Stream);
        }
        s.last = now;
        Ok(())
    }
    /// A signed record at `seq` came in stream `w` of `peer`: it raises the
    /// bound for DONE. The responder's summary and DONE are not evidence
    /// (D-03).
    pub(super) fn signed(&mut self, peer: Id, w: u32, seq: u64) {
        if let Some(stream) = self.wants.get_mut(&(peer, w)) {
            stream.ceiling = stream.ceiling.max(seq);
        }
    }
    /// A fragment of record `h` in stream `w` of `peer`.
    pub(super) fn fragment(&mut self, peer: Id, w: u32, h: Id, now: u64) -> Check<()> {
        let s = self.wants.get_mut(&(peer, w)).ok_or(Reason::Stream)?;
        s.partial.insert(h);
        if s.partial.len() > REASSEMBLY_PER_PEER {
            self.wants.remove(&(peer, w));
            return Err(Reason::Reassembly);
        }
        s.last = now;
        Ok(())
    }
    /// Record `h` of stream `w` of `peer` is assembled.
    pub(super) fn assembled(&mut self, peer: Id, w: u32, h: Id) {
        if let Some(s) = self.wants.get_mut(&(peer, w)) {
            s.partial.remove(&h);
        }
    }
    /// End the streams idle for WANT_TIMEOUT. An unanswered WANT moves to
    /// another peer next cycle (D-09).
    fn expire(&mut self, now: u64, own: Id) {
        let idle: Vec<_> = self
            .wants
            .iter()
            .filter(|(_, w)| now.saturating_sub(w.last) >= WANT_TIMEOUT)
            .map(|(id, w)| (*id, w.peer, w.author))
            .collect();
        for (id, peer, author) in idle {
            self.wants.remove(&id);
            if author == own {
                self.asked.insert(peer);
            }
            if let Some(&w) = self.offers.get(&peer).and_then(|o| o.get(&author)) {
                self.refused.insert((peer, author), w);
            }
        }
    }
}
impl Node {
    pub fn digest(&self) -> Id {
        let mut h = blake3::Hasher::new();
        for (a, w) in &self.db.marks {
            h.update(a);
            h.update(&w.to_be_bytes());
        }
        h.finalize().as_bytes()[..16].try_into().unwrap()
    }
    /// A SUM to `a` at its route.
    pub(super) fn sum(&mut self, a: Id) {
        if let Some(to) = self.addr(a) {
            self.send(to, a, Msg::Sum(self.digest()))
        }
    }
    /// A SUM round: SUM to every member, down ones included; a member
    /// without a session gets a series, a down one a new series if none
    /// runs.
    pub(super) fn summaries(&mut self) {
        self.jitter = self.jitter.wrapping_mul(1664525).wrapping_add(1013904223);
        self.repair.sum_due =
            self.now + SUM_PERIOD * 4 / 5 + u64::from(self.jitter) % (SUM_PERIOD * 2 / 5 + 1);
        let digest = self.digest();
        self.log("sum", json!({}));
        for a in self.peers() {
            if self.net.peers.get(&a).is_some_and(|p| p.down) {
                self.connect(a)
            }
            if let Some(x) = self.addr(a) {
                self.send(x, a, Msg::Sum(digest))
            }
        }
        self.greet()
    }
    /// The repair timers: the startup window and idle streams.
    pub(super) fn repair_tick(&mut self, now: u64) {
        self.recover();
        self.settle();
        self.repair.expire(now, self.db.own);
    }
    /// SUM, SUMFULL, WANT or DONE of `a` in its current session.
    pub(super) fn repair_msg(&mut self, a: Id, m: Msg) -> Check<()> {
        match m {
            Msg::Sum(h) => {
                if h != self.digest() {
                    self.full(a)
                }
            }
            Msg::Full(page, total, pairs) => self.page(a, page, total, pairs),
            Msg::Want(w, author, f) => self.answer(a, w, author, f),
            Msg::Done(_, w, author, f, t) => {
                if let Err(e) = self.done(a, w, author, f, t) {
                    // A refused DONE ends the stream so another peer can
                    // answer. The same offer from this peer is not
                    // requested again until a signed record covers it.
                    if self.repair.wants.remove(&(a, w)).is_some() {
                        if e == Reason::Unverified {
                            self.repair.refused.insert((a, author), t);
                        }
                        self.request();
                    }
                    return Err(e);
                }
            }
            _ => {}
        }
        Ok(())
    }
    /// SUMFULL pages to `a` at its route: a late or replayed datagram,
    /// which does not route, never directs the answer.
    fn full(&mut self, a: Id) {
        let Some(to) = self.addr(a) else { return };
        let mtu = self.size(to);
        let marks: Vec<_> = self.db.marks.iter().map(|(a, w)| (*a, *w)).collect();
        let cap = (mtu - HEADER - 2) / 24;
        for (i, b) in marks.chunks(cap).enumerate() {
            self.send(
                to,
                a,
                Msg::Full(i as u8, marks.len().div_ceil(cap) as u8, b.to_vec()),
            )
        }
    }
    /// A SUMFULL page of `a`: its offers, which a complete set of pages
    /// replaces.
    fn page(&mut self, a: Id, page: u8, total: u8, pairs: Vec<(Id, u64)>) {
        let mut pages = self.repair.pages.remove(&a).unwrap_or_default();
        if pages.total != total || pages.received.contains(&page) {
            pages = Pages {
                total,
                ..Default::default()
            };
        }
        pages.received.insert(page);
        for (author, w) in pairs {
            if w < u64::MAX && (self.db.members.contains_key(&author) || self.root(author)) {
                pages.authors.insert(author);
                self.repair.offers.entry(a).or_default().insert(author, w);
            }
        }
        if pages.received.len() == total as usize {
            (self.repair.offers.entry(a).or_default()).retain(|id, _| pages.authors.contains(id));
        } else {
            self.repair.pages.insert(a, pages);
        }
        self.request()
    }
    /// The highest sequence of `a` that a signature establishes locally. A
    /// root's marks are manifest serials, which never exceed the installed one.
    pub(super) fn verified(&self, a: Id) -> u64 {
        if self.root(a) {
            // Another root's last manifest precedes the installed serial.
            let serial = if a == self.db.signed.author {
                self.db.signed.seq
            } else {
                self.db.signed.seq.saturating_sub(1)
            };
            return serial.max(self.db.mark(a));
        }
        self.db.mark(a).max(
            self.db
                .index
                .get(&a)
                .and_then(|idx| idx.last_key_value())
                .map_or(0, |(n, _)| *n),
        )
    }
    fn request(&mut self) {
        self.recover();
        let mut options = BTreeMap::new();
        for (&peer, marks) in &self.repair.offers {
            if self.net.peers.get(&peer).is_some_and(|p| p.down) {
                continue;
            }
            // An unmeasured peer ranks after every measured one (D-09).
            let srtt = (self.net.peers.get(&peer))
                .map(|p| p.srtt)
                .filter(|s| *s > 0)
                .unwrap_or(u64::MAX);
            for (&a, &w) in marks {
                let root = self.root(a);
                if !root && !self.db.members.contains_key(&a) {
                    continue;
                }
                if self.addr(peer).is_none()
                    || !self.ready(peer)
                    || w <= self.db.mark(a)
                    || (self.repair.refused.get(&(peer, a)))
                        .is_some_and(|&t| w <= t && t > self.verified(a))
                    || self.repair.wants.values().any(|x| x.author == a)
                {
                    continue;
                }
                let order = (!root, a);
                let best = options.entry(order).or_insert((srtt, peer));
                *best = (*best).min((srtt, peer))
            }
        }
        for ((_, a), (_, peer)) in options {
            if self.repair.wants.len() >= WANT_PARALLEL {
                break;
            }
            self.want(peer, a, self.db.mark(a))
        }
    }
    /// During the startup window ask every reachable member for the own
    /// records it holds above the startup watermark, including those above
    /// its mark for this node (D-12).
    fn recover(&mut self) {
        if self.repair.settled {
            return;
        }
        let own = self.db.own;
        let mut peers: Vec<_> = (self.db.members.keys())
            .filter(|&&p| {
                p != own
                    && !self.repair.tried.contains(&p)
                    && self.ready(p)
                    && self.addr(p).is_some()
                    && !self.net.peers.get(&p).is_some_and(|x| x.down)
            })
            .map(|&p| {
                let srtt = self.net.peers.get(&p).map(|x| x.srtt).filter(|s| *s > 0);
                (srtt.unwrap_or(u64::MAX), p)
            })
            .collect();
        peers.sort();
        for (_, p) in peers {
            if self.repair.wants.len() >= WANT_PARALLEL {
                break;
            }
            self.repair.tried.insert(p);
            self.want(p, own, self.repair.w0)
        }
    }
    fn want(&mut self, peer: Id, a: Id, from: u64) {
        let Some(to) = self.addr(peer) else { return };
        let Some(s) = self.net.links.get_mut(&peer).and_then(Link::ready) else {
            return;
        };
        let w = s.want_id();
        self.repair.wants.insert(
            (peer, w),
            Want {
                ceiling: 0,
                peer,
                author: a,
                from,
                last: self.now,
                partial: Default::default(),
            },
        );
        self.log(
            "want",
            json!({"want_id":w,"author":hex(&a),"from":from,"peer":hex(&peer)}),
        );
        self.send(to, peer, Msg::Want(w, a, from))
    }
    fn answer(&mut self, peer: Id, w: u32, a: Id, from: u64) {
        let mut to = self.db.mark(a);
        // The author recovering its own records gets every record held
        // above from, also above the mark, and always a DONE (D-12).
        let own = a == peer;
        if own {
            if from == u64::MAX {
                return;
            }
            to = to.max(from)
        } else if to <= from {
            return;
        }
        let top = if own { u64::MAX } else { to };
        let p = self.net.peers.entry(peer).or_default();
        if !p.can_stream(w) {
            return;
        }
        if a == self.db.signed.author {
            p.enqueue(self.db.signed.clone(), w)
        } else if let Some(idx) = self.db.index.get(&a) {
            for (_, path) in idx.range(from + 1..=top) {
                p.enqueue(self.db.get(a, path).unwrap().clone(), w)
            }
        }
        p.finish(w, a, from, to)
    }
    pub(super) fn done(&mut self, peer: Id, w: u32, a: Id, from: u64, to: u64) -> Check<()> {
        let stream = self.repair.wants.get(&(peer, w)).ok_or(Reason::Stream)?;
        if stream.author != a
            || stream.from != from
            || !stream.partial.is_empty()
            || self.db.mark(a) < from
            || to < from
        {
            return Err(Reason::Stream);
        }
        if to > stream.ceiling.max(self.verified(a)) {
            return Err(Reason::Unverified);
        }
        self.repair.wants.remove(&(peer, w));
        if a == self.db.own {
            self.repair.asked.insert(peer);
            self.db.next = self.db.next.max(to.saturating_add(1));
            if self.db.next >= self.db.bound {
                self.reserve()?
            }
        }
        // Inside the startup window only settle raises the own mark: a DONE
        // could otherwise carry it over a tail another peer still holds.
        let old_mark = self.db.mark(a);
        if a != self.db.own || self.repair.settled {
            self.db.advance(a, to);
        }
        if self.db.mark(a) != old_mark {
            self.log(
                "w",
                json!({"author":hex(&a),"from":old_mark,"to":self.db.mark(a)}),
            )
        }
        self.log(
            "done",
            json!({"want_id":w,"author":hex(&a),"from":from,"to":to}),
        );
        self.settle();
        self.request();
        Ok(())
    }
    /// Close the startup window once every reachable member has answered
    /// the own WANT or START_WAIT has elapsed: raise the own mark over the
    /// own records held. Peers then catch up by WANT.
    pub(super) fn settle(&mut self) {
        if self.repair.settled {
            return;
        }
        let own = self.db.own;
        let waiting = self.db.members.keys().any(|&p| {
            p != own
                && !self.repair.asked.contains(&p)
                && self.addr(p).is_some()
                && !self.net.peers.get(&p).is_some_and(|x| x.down)
        });
        if waiting && self.now < self.start + START_WAIT {
            return;
        }
        self.repair.settled = true;
        let top = (self.db.index.get(&own))
            .and_then(|m| m.last_key_value())
            .map_or(0, |(s, _)| *s);
        let old_mark = self.db.mark(own);
        if self.lost {
            // Above every own sequence a peer returned, and far enough
            // above for any it holds no record of any more.
            let high = (self.db.next - 1).max(top).max(old_mark);
            self.db.next = high.saturating_add(SEQ_GAP);
            self.db.bound = self.db.next;
            self.lost = false;
            let _ = self.reserve();
        }
        if top > old_mark {
            self.db.advance(own, top);
            self.log(
                "w",
                json!({"author":hex(&own),"from":old_mark,"to":self.db.mark(own)}),
            )
        }
    }
}
#[cfg(test)]
#[path = "repair_tests.rs"]
mod tests;
