//! Delivery to one member within one session: sliding receive window,
//! delayed acknowledgements and congestion control. A new session starts
//! it over ([`Peer::renew`]).
use crate::{consts::*, id::*, record::*, wire::*};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
struct Flight {
    msg: Msg,
    /// The record of a direct push, queued again in a new session.
    push: Option<Record>,
    time: u64,
    rto: u64,
    retries: u8,
}
enum Job {
    Data(Record, u32, usize),
    End(u32, Id, u64, u64),
}
pub struct Peer {
    pub down: bool,
    pub srtt: u64,
    variance: u64,
    grow: u64,
    cwnd: usize,
    credit: usize,
    next: u32,
    flight: BTreeMap<u32, Flight>,
    queue: VecDeque<Job>,
    through: u32,
    window: BTreeSet<u32>,
    acks: BTreeSet<u32>,
    due: u64,
}
impl Default for Peer {
    fn default() -> Self {
        Self {
            down: false,
            srtt: 0,
            variance: 0,
            grow: 0,
            cwnd: CWND_INIT,
            credit: INPUT_QUEUE,
            next: 1,
            flight: Default::default(),
            queue: Default::default(),
            through: 0,
            window: Default::default(),
            acks: Default::default(),
            due: 0,
        }
    }
}
impl Peer {
    pub fn can_stream(&self, w: u32) -> bool {
        self.queue
            .iter()
            .filter(|j| matches!(j, Job::End(..)))
            .count()
            < WANT_PARALLEL
            && !self
                .queue
                .iter()
                .any(|j| matches!(j,Job::End(id,..) if *id==w))
    }
    pub fn prune(&mut self, db: &crate::db::Db) {
        self.queue.retain(|j| match j {
            Job::Data(r, _, 0) if r.path == "_manifest" => db.signed.hash == r.hash,
            Job::Data(r, _, 0) => db.get(r.author, &r.path).is_some_and(|v| v.hash == r.hash),
            _ => true,
        })
    }
    pub fn pending(&self) -> usize {
        self.flight.len() + self.queue.len()
    }
    pub fn enqueue(&mut self, r: Record, w: u32) {
        if self.down {
            return;
        }
        if w == 0 {
            self.queue.retain(
                |j| !matches!(j,Job::Data(old,0,0) if r.author==old.author&&r.path==old.path),
            )
        }
        self.queue.push_back(Job::Data(r, w, 0))
    }
    pub fn finish(&mut self, w: u32, a: Id, f: u64, t: u64) {
        self.queue.push_back(Job::End(w, a, f, t))
    }
    /// A new session with the member: the delivery state of the previous
    /// one goes (receive state, acknowledgements, datagrams in flight,
    /// stream jobs) and IDs start at one. Direct pushes not yet
    /// acknowledged are queued again, in their order.
    pub fn renew(&mut self) {
        let old = std::mem::take(self);
        let flight = old.flight.into_values().filter_map(|f| f.push);
        let queued = old.queue.into_iter().filter_map(|j| match j {
            Job::Data(r, 0, _) => Some(r),
            _ => None,
        });
        let mut seen = BTreeSet::new();
        for r in flight.chain(queued) {
            if seen.insert(r.hash) {
                self.enqueue(r, 0)
            }
        }
    }
    /// Contact is lost: unsent jobs go; datagrams already numbered stay in
    /// flight with fresh retries, so a datagram of the same session that
    /// restores contact leaves no hole in the peer's receive window.
    pub fn lose(&mut self) {
        self.down = true;
        for f in self.flight.values_mut() {
            f.retries = 0;
            f.rto = RTO_INIT;
        }
        self.queue.clear();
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
    pub fn ack(&mut self, now: u64, credit: u16) -> Option<Msg> {
        if self.acks.is_empty() || self.acks.len() < ACK_EVERY && self.due > now {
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
        self.flight.retain(|&n, f| {
            if !ranges.iter().any(|&(a, k)| n >= a && n - a < u32::from(k)) {
                return true;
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
        // A zero credit still allows one packet in flight. It probes the
        // closed window, so the next ACK can open it again (D-06).
        while self.flight.len() < self.cwnd.min(self.credit.max(1)) {
            let Some(job) = self.queue.front_mut() else {
                break;
            };
            let n = self.next;
            let mut push = None;
            let (msg, done) = match job {
                Job::Data(r, w, offset) => {
                    if *w == 0 {
                        push = Some(r.clone())
                    }
                    let raw = &r.raw;
                    if raw.len() + HEADER + 12 <= mtu {
                        (Msg::Rec(n, *w, vec![raw.to_vec()]), true)
                    } else {
                        let end = (*offset + mtu - FRAG_HEADER).min(raw.len());
                        let m = Msg::Frag(
                            n,
                            *w,
                            r.hash,
                            raw.len() as u32,
                            *offset as u32,
                            raw[*offset..end].to_vec(),
                        );
                        *offset = end;
                        (m, end == raw.len())
                    }
                }
                Job::End(w, a, f, t) => {
                    if self
                        .flight
                        .values()
                        .any(|x| matches!(x.msg,Msg::Rec(_,v,_)|Msg::Frag(_,v,..) if v==*w))
                    {
                        break;
                    }
                    (Msg::Done(n, *w, *a, *f, *t), true)
                }
            };
            if done
                && let Some(Job::Data(_, w, _)) = self.queue.pop_front()
                && w != 0
            {
                // Each stream is contiguous through its DONE. Yield at record
                // boundaries so a large reply cannot starve another WANT.
                let remaining = self
                    .queue
                    .iter()
                    .take_while(|job| match job {
                        Job::Data(_, id, _) | Job::End(id, ..) => *id == w,
                    })
                    .count();
                self.queue.rotate_left(remaining);
            }
            self.next = n.wrapping_add(1).max(1);
            let rto = if self.srtt == 0 {
                RTO_INIT
            } else {
                (self.srtt + 4 * self.variance).clamp(RTO_MIN, RTO_MAX)
            };
            self.flight.insert(
                n,
                Flight {
                    msg: msg.clone(),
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
    #[test]
    fn simultaneous_wants_share_the_window() {
        let (_, key) = crate::db::tests::fixture();
        let mut p = Peer::default();
        for w in 1..=4 {
            for i in 1..=4 {
                p.enqueue(crate::db::tests::rec(&key, i, &i.to_string(), 10), w);
            }
            p.finish(w, [1; 16], 0, 4);
        }
        for round in 0..4 {
            let batch = p.poll(round * 100, 1200);
            assert_eq!(batch.len(), 4);
            for (i, (msg, _)) in batch.iter().enumerate() {
                let Msg::Rec(_, want, records) = msg else {
                    panic!("early DONE")
                };
                assert_eq!(*want, i as u32 + 1);
                assert_eq!(Record::parse(&records[0]).unwrap().seq, round + 1);
            }
            p.acknowledged(round * 100 + 50, &[(round as u32 * 4 + 1, 4)], 4);
        }
        let done = p.poll(400, 1200);
        assert_eq!(done.len(), 4);
        assert!(done.iter().all(|(m, _)| matches!(m, Msg::Done(..))));
    }
    #[test]
    fn zero_credit_probes_with_one_packet() {
        let (_, k) = crate::db::tests::fixture();
        let mut p = Peer::default();
        p.enqueue(crate::db::tests::rec(&k, 1, "a", 10), 0);
        assert_eq!(p.poll(0, 1200).len(), 1);
        p.acknowledged(10, &[(1, 1)], 0);
        for i in 2..=3 {
            p.enqueue(crate::db::tests::rec(&k, i, &i.to_string(), 10), 0);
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
        assert_eq!(p.ack(20, 8), Some(Msg::Ack(vec![(1, 2)], 8)))
    }
    #[test]
    fn a_new_session_queues_the_pushes_again() {
        let (_, k) = crate::db::tests::fixture();
        let rec = |i: u64, p: &str| crate::db::tests::rec(&k, i, p, 10);
        let mut p = Peer::default();
        p.enqueue(rec(1, "a"), 0);
        p.enqueue(rec(2, "b"), 7);
        p.finish(7, [1; 16], 0, 2);
        p.enqueue(rec(3, "c"), 0);
        p.enqueue(rec(4, "d"), 0);
        assert_eq!(p.poll(0, 1200).len(), 4);
        assert!(p.receive(40, 0).unwrap());
        p.acknowledged(10, &[(4, 1)], 8);
        p.srtt = 99;
        p.down = true;
        p.renew();
        // The receive state starts over: the peer numbers from one.
        assert!(p.receive(1, 0).unwrap());
        assert_eq!(p.ack(100, 8), Some(Msg::Ack(vec![(1, 1)], 8)));
        assert!(!p.down && p.srtt == 0);
        // Unacknowledged pushes go again from ID one; the stream and the
        // acknowledged push are gone.
        let out = p.poll(200, 1200);
        let sent: Vec<_> = out
            .iter()
            .map(|(m, retry)| match m {
                Msg::Rec(n, 0, r) => (*n, Record::parse(&r[0]).unwrap().path, *retry),
                m => panic!("{m:?}"),
            })
            .collect();
        assert_eq!(sent, [(1, "a".into(), false), (2, "c".into(), false)]);
        assert_eq!(p.pending(), 2);
    }
    #[test]
    fn retries() {
        let mut p = Peer::default();
        p.finish(1, [0; 16], 0, 1);
        assert_eq!(p.poll(0, 600).len(), 1);
        assert!(p.poll(499, 600).is_empty());
        for i in 1..=6 {
            assert!(p.poll(i * 3000, 600)[0].1)
        }
        p.poll(21000, 600);
        assert!(p.down)
    }
}
