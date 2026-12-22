//! Delivery to one member within one session: sliding receive window,
//! delayed acknowledgements and congestion control. A new session starts
//! it over ([`Peer::renew`]).
use crate::{consts::*, id::*, record::*, wire::*};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
struct Flight {
    msg: Msg,
    /// The hash of the record it carries.
    hash: Option<Id>,
    /// The record of a direct push, queued again in a new session.
    push: Option<Record>,
    time: u64,
    rto: u64,
    retries: u8,
}
/// A record to send, whether it is a push, and the offset sent so far.
struct Job(Record, bool, usize);
pub struct Peer {
    pub down: bool,
    /// The lowest sequence among the pushes not acknowledged when contact
    /// was last lost, the manifest aside: where the down catch-up starts.
    pub lowest: Option<u64>,
    pub srtt: u64,
    variance: u64,
    grow: u64,
    cwnd: usize,
    credit: usize,
    next: u32,
    flight: BTreeMap<u32, Flight>,
    /// SYNC frames, numbered when queued; they go ahead of records.
    syncs: VecDeque<Msg>,
    queue: VecDeque<Job>,
    through: u32,
    window: BTreeSet<u32>,
    acks: BTreeSet<u32>,
    due: u64,
    /// Queued jobs and datagrams in flight by record hash: `holds` and
    /// `enqueue` without a scan of the queue.
    held: BTreeMap<Id, usize>,
}
impl Default for Peer {
    fn default() -> Self {
        Self {
            down: false,
            lowest: None,
            srtt: 0,
            variance: 0,
            grow: 0,
            cwnd: CWND_INIT,
            credit: INPUT_QUEUE,
            next: 1,
            flight: Default::default(),
            syncs: Default::default(),
            queue: Default::default(),
            through: 0,
            window: Default::default(),
            acks: Default::default(),
            due: 0,
            held: Default::default(),
        }
    }
}
fn hold(held: &mut BTreeMap<Id, usize>, h: Id) {
    *held.entry(h).or_default() += 1
}
fn release(held: &mut BTreeMap<Id, usize>, h: &Id) {
    if let Some(c) = held.get_mut(h) {
        *c -= 1;
        if *c == 0 {
            held.remove(h);
        }
    }
}
impl Peer {
    /// Unsent records that are no longer current go.
    pub fn prune(&mut self, db: &crate::db::Db) {
        let held = &mut self.held;
        self.queue.retain(|Job(r, _, offset)| {
            let keep = *offset > 0
                || if r.path == "_manifest" {
                    db.signed.hash == r.hash
                } else {
                    db.get(r.author, &r.path).is_some_and(|v| v.hash == r.hash)
                };
            if !keep {
                release(held, &r.hash)
            }
            keep
        })
    }
    pub fn pending(&self) -> usize {
        self.flight.len() + self.syncs.len() + self.queue.len()
    }
    /// Whether record `h` is queued or in flight.
    pub fn holds(&self, h: &Id) -> bool {
        self.held.contains_key(h)
    }
    /// Queue a record, a push or not. A record already queued or in flight
    /// is not queued again; it replaces an unsent older version of its
    /// topic.
    pub fn enqueue(&mut self, r: Record, push: bool) {
        if self.down || self.holds(&r.hash) {
            return;
        }
        let held = &mut self.held;
        self.queue.retain(|Job(old, _, offset)| {
            let keep = *offset > 0 || r.author != old.author || r.path != old.path;
            if !keep {
                release(held, &old.hash)
            }
            keep
        });
        hold(&mut self.held, r.hash);
        self.queue.push_back(Job(r, push, 0))
    }
    /// Take the next message ID.
    pub(crate) fn number(&mut self) -> u32 {
        let n = self.next;
        self.next = n.wrapping_add(1).max(1);
        n
    }
    /// Queue a SYNC frame with the next message ID, which it returns.
    pub fn sync(&mut self, query: u32, op: Op) -> u32 {
        let n = self.number();
        self.syncs.push_back(Msg::Sync(n, query, op));
        n
    }
    /// A new session with the member: the delivery state of the previous
    /// one goes (receive state, acknowledgements, datagrams in flight, SYNC
    /// frames, records sent by sync) and IDs start at one. Direct pushes
    /// not yet acknowledged are queued again, in their order.
    pub fn renew(&mut self) {
        let old = std::mem::take(self);
        let flight = old.flight.into_values().filter_map(|f| f.push);
        let queued = (old.queue.into_iter()).filter_map(|Job(r, push, _)| push.then_some(r));
        for r in flight.chain(queued) {
            self.enqueue(r, true)
        }
    }
    /// Contact is lost: unsent records go; datagrams already numbered stay
    /// with fresh retries, so a datagram of the same session that restores
    /// contact leaves no hole in the peer's receive window.
    pub fn lose(&mut self) {
        self.down = true;
        let flight = self.flight.values().filter_map(|f| f.push.as_ref());
        let queued = (self.queue.iter()).filter_map(|Job(r, push, _)| push.then_some(r));
        self.lowest = (flight.chain(queued))
            .filter(|r| r.path != "_manifest")
            .map(|r| r.seq)
            .min();
        for f in self.flight.values_mut() {
            f.retries = 0;
            f.rto = RTO_INIT;
        }
        for Job(r, ..) in std::mem::take(&mut self.queue) {
            release(&mut self.held, &r.hash)
        }
    }
    pub fn receive(&mut self, n: u32, now: u64) -> Check<bool> {
        if n == 0 {
            return Ok(true);
        }
        if n > self.through.saturating_add(INPUT_QUEUE as u32) {
            return Err(Reason::Window);
        }
        if self.acks.is_empty() {
            self.due = now + ACK_DELAY
        }
        self.acks.insert(n);
        if n <= self.through || !self.window.insert(n) {
            return Ok(false);
        }
        while self.through < u32::MAX && self.window.remove(&(self.through + 1)) {
            self.through += 1
        }
        Ok(true)
    }
    /// The ACK that is due, or with `now` set one at once, ranges or not.
    pub fn ack(&mut self, now: u64, credit: u16, force: bool) -> Option<Msg> {
        if !force && (self.acks.is_empty() || self.acks.len() < ACK_EVERY && self.due > now) {
            return None;
        }
        let mut ranges: Vec<(u32, u16)> = vec![];
        for n in std::mem::take(&mut self.acks) {
            if let Some((a, k)) = ranges.last_mut()
                && a.checked_add(*k as u32) == Some(n)
            {
                *k += 1
            } else {
                ranges.push((n, 1))
            }
        }
        Some(Msg::Ack(ranges, credit))
    }
    pub fn acknowledged(&mut self, now: u64, ranges: &[(u32, u16)], credit: u16) {
        self.credit = credit as usize;
        let held = &mut self.held;
        self.flight.retain(|&n, f| {
            if !ranges.iter().any(|&(a, k)| n >= a && n - a < u32::from(k)) {
                return true;
            }
            if let Some(h) = &f.hash {
                release(held, h)
            }
            if f.retries == 0 {
                let sample = now.saturating_sub(f.time).max(1);
                if self.srtt == 0 {
                    self.srtt = sample;
                    self.variance = sample / 2
                } else {
                    self.variance = (self.variance * 3 + self.srtt.abs_diff(sample)) / 4;
                    self.srtt = (7 * self.srtt + sample) / 8
                }
                if now >= self.grow {
                    self.cwnd = (self.cwnd + 1).min(CWND_MAX);
                    self.grow = now + self.srtt
                }
            }
            false
        });
    }
    pub fn poll(&mut self, now: u64, mtu: usize) -> Vec<(Msg, bool)> {
        let mut out = vec![];
        if self.down {
            return out;
        }
        let mut loss = false;
        for f in self.flight.values_mut() {
            if now.saturating_sub(f.time) < f.rto {
                continue;
            }
            if f.retries >= RETRIES {
                self.lose();
                return vec![];
            }
            if !loss {
                self.cwnd = (self.cwnd / 2).max(CWND_MIN);
                self.grow = now + self.srtt;
                loss = true
            }
            f.retries += 1;
            f.time = now;
            f.rto = (f.rto * 2).min(RTO_MAX);
            out.push((f.msg.clone(), true))
        }
        let rto = if self.srtt == 0 {
            RTO_INIT
        } else {
            (self.srtt + 4 * self.variance).clamp(RTO_MIN, RTO_MAX)
        };
        // A zero credit still allows one packet in flight. It probes the
        // closed window, so the next ACK can open it again (D-06).
        while self.flight.len() < self.cwnd.min(self.credit.max(1)) {
            let (n, msg, hash, push) = if let Some(m) = self.syncs.pop_front() {
                (m.number().unwrap(), m, None, None)
            } else {
                let Some(Job(r, push, offset)) = self.queue.front_mut() else {
                    break;
                };
                let n = self.next;
                self.next = n.wrapping_add(1).max(1);
                let raw = &r.raw;
                let (msg, done) = if raw.len() + HEADER + 8 <= mtu {
                    (Msg::Rec(n, vec![raw.to_vec()]), true)
                } else {
                    let end = (*offset + mtu - FRAG_HEADER).min(raw.len());
                    let m = Msg::Frag(
                        n,
                        r.hash,
                        raw.len() as u32,
                        *offset as u32,
                        raw[*offset..end].to_vec(),
                    );
                    *offset = end;
                    (m, end == raw.len())
                };
                let (hash, push) = (Some(r.hash), push.then(|| r.clone()));
                let r_hash = r.hash;
                hold(&mut self.held, r_hash);
                if done {
                    self.queue.pop_front();
                    release(&mut self.held, &r_hash);
                }
                (n, msg, hash, push)
            };
            self.flight.insert(
                n,
                Flight {
                    msg: msg.clone(),
                    hash,
                    push,
                    time: now,
                    rto,
                    retries: 0,
                },
            );
            out.push((msg, false))
        }
        out
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::{fixture, rec};
    /// SYNC frames go ahead of queued records, within the window.
    #[test]
    fn sync_frames_go_first() {
        let (_, k) = fixture();
        let mut p = Peer::default();
        for i in 1..=6 {
            p.enqueue(rec(&k, i, &i.to_string(), 10), false);
        }
        assert_eq!(p.poll(0, 1200).len(), CWND_INIT);
        let n = p.sync(0, Op::Done);
        assert_eq!(n, 5);
        p.acknowledged(10, &[(1, 1)], 8);
        let out = p.poll(20, 1200);
        assert!(matches!(out[0].0, Msg::Sync(5, 0, Op::Done)));
        assert!(matches!(out[1].0, Msg::Rec(6, _)));
    }
    /// A record queued or in flight is not queued again; a newer version
    /// replaces an unsent older one.
    #[test]
    fn a_record_is_queued_once() {
        let (_, k) = fixture();
        let mut p = Peer::default();
        let a = rec(&k, 1, "a", 10);
        p.enqueue(a.clone(), false);
        p.enqueue(a.clone(), true);
        assert_eq!(p.pending(), 1);
        p.poll(0, 1200);
        p.enqueue(a.clone(), false);
        assert!(p.holds(&a.hash) && p.pending() == 1);
        p.credit = 1;
        p.enqueue(rec(&k, 2, "b", 10), false);
        let newer = rec(&k, 3, "b", 10);
        p.enqueue(newer.clone(), false);
        assert_eq!(p.pending(), 2);
        assert!(p.holds(&newer.hash));
    }
    /// The hash index equals a scan of the queue and the flight through
    /// queueing, replacement, fragments, acknowledgements, loss and a new
    /// session.
    #[test]
    fn the_hash_index_follows_the_queue() {
        let (_, k) = fixture();
        let mut p = Peer::default();
        let check = |p: &Peer| {
            let mut scan: BTreeMap<Id, usize> = BTreeMap::new();
            for Job(r, ..) in &p.queue {
                *scan.entry(r.hash).or_default() += 1
            }
            for f in p.flight.values() {
                if let Some(h) = f.hash {
                    *scan.entry(h).or_default() += 1
                }
            }
            assert_eq!(p.held, scan);
        };
        let big = |i: u64, path: &str| {
            let mut r = rec(&k, i, path, 10);
            let mut raw = r.raw.to_vec();
            raw.resize(3000, 0);
            r.raw = raw.into();
            r
        };
        let mut seq = 1;
        for round in 0..6u64 {
            for i in 0..5 {
                p.enqueue(rec(&k, seq, &format!("t{i}"), 10), round % 2 == 0);
                seq += 1;
            }
            p.enqueue(big(seq, "big"), false);
            seq += 1;
            check(&p);
            p.poll(round * 100, 1200);
            check(&p);
            p.acknowledged(round * 100 + 10, &[(1 + round as u32 * 3, 4)], 8);
            check(&p);
            if round == 3 {
                p.lose();
                check(&p);
                p.down = false;
            }
        }
        p.renew();
        check(&p);
        p.poll(1000, 600);
        check(&p);
    }
    #[test]
    fn zero_credit_probes_with_one_packet() {
        let (_, k) = fixture();
        let mut p = Peer::default();
        p.enqueue(rec(&k, 1, "a", 10), true);
        assert_eq!(p.poll(0, 1200).len(), 1);
        p.acknowledged(10, &[(1, 1)], 0);
        for i in 2..=3 {
            p.enqueue(rec(&k, i, &i.to_string(), 10), true);
        }
        assert_eq!(p.poll(20, 1200).len(), 1);
        assert!(p.poll(30, 1200).is_empty());
        p.acknowledged(40, &[(2, 1)], 8);
        assert_eq!(p.poll(50, 1200).len(), 1);
    }
    #[test]
    fn window() {
        let mut p = Peer::default();
        assert_eq!(p.receive(1025, 0), Err(Reason::Window));
        assert!(p.receive(2, 0).unwrap());
        assert!(!p.receive(2, 1).unwrap());
        assert!(p.receive(1, 2).unwrap());
        assert_eq!(p.through, 2);
        assert_eq!(p.ack(20, 8, false), Some(Msg::Ack(vec![(1, 2)], 8)));
        assert_eq!(p.ack(20, 8, false), None);
        assert_eq!(p.ack(20, 8, true), Some(Msg::Ack(vec![], 8)));
    }
    #[test]
    fn a_new_session_queues_the_pushes_again() {
        let (_, k) = fixture();
        let rec = |i: u64, p: &str| rec(&k, i, p, 10);
        let mut p = Peer::default();
        p.enqueue(rec(1, "a"), true);
        p.enqueue(rec(2, "b"), false);
        p.sync(0, Op::Done);
        p.enqueue(rec(3, "c"), true);
        p.enqueue(rec(4, "d"), true);
        assert_eq!(p.poll(0, 1200).len(), 4);
        assert!(p.receive(40, 0).unwrap());
        p.acknowledged(10, &[(4, 1)], 8);
        p.srtt = 99;
        p.down = true;
        p.renew();
        // The receive state starts over: the peer numbers from one.
        assert!(p.receive(1, 0).unwrap());
        assert_eq!(p.ack(100, 8, false), Some(Msg::Ack(vec![(1, 1)], 8)));
        assert!(!p.down && p.srtt == 0);
        // Unacknowledged pushes go again from ID one; the sync frame, the
        // record sent by sync and the acknowledged push are gone.
        let out = p.poll(200, 1200);
        let sent: Vec<_> = out
            .iter()
            .map(|(m, retry)| match m {
                Msg::Rec(n, r) => (*n, Record::parse(&r[0]).unwrap().path, *retry),
                m => panic!("{m:?}"),
            })
            .collect();
        assert_eq!(sent, [(1, "a".into(), false), (2, "d".into(), false)]);
        assert_eq!(p.pending(), 2);
    }
    #[test]
    fn retries() {
        let mut p = Peer::default();
        p.sync(0, Op::Done);
        assert_eq!(p.poll(0, 600).len(), 1);
        assert!(p.poll(499, 600).is_empty());
        for i in 1..=6 {
            assert!(p.poll(i * 3000, 600)[0].1)
        }
        p.poll(21000, 600);
        assert!(p.down)
    }
}
