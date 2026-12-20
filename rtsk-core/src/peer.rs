//! Sliding receive window, delayed acknowledgements and congestion control.
use crate::{consts::*, id::*, record::*, wire::*};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
struct Flight {
    msg: Msg,
    time: u64,
    rto: u64,
    retries: u8,
}
enum Job {
    Data(Record, u32, usize),
    End(u32, Id, u64, u64),
}
pub struct Peer {
    pub epoch: Option<u32>,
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
    /// Where the receive state last resumed at the sender's ID, and the IDs
    /// below it seen since: up to INPUT_QUEUE of them are still new.
    resumed: u32,
    below: BTreeSet<u32>,
    acks: BTreeSet<u32>,
    due: u64,
}
impl Default for Peer {
    fn default() -> Self {
        Self {
            epoch: None,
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
            resumed: 0,
            below: Default::default(),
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
    /// Drop unsent jobs; datagrams in flight keep their IDs.
    pub fn clear_queue(&mut self) {
        self.queue.clear()
    }
    /// Acknowledge `n` without tracking it: an excluded node takes every
    /// datagram as new, since only idempotent manifests matter to it.
    pub fn ack_only(&mut self, n: u32, now: u64) {
        if self.acks.is_empty() {
            self.due = now + ACK_DELAY
        }
        self.acks.insert(n);
    }
    /// Restart the receive state at the sender's ID `n`: this side has no
    /// receive state the sender's IDs follow (it started, returned or got
    /// the member back). IDs up to INPUT_QUEUE below `n` that arrive later
    /// (sent earlier, reordered or retransmitted) are still new once each.
    pub fn resume(&mut self, n: u32, now: u64) -> Check<bool> {
        self.through = n.saturating_sub(1);
        self.window.clear();
        self.resumed = n;
        self.below.clear();
        self.receive(n, now)
    }
    /// The peer restarted (a new epoch): it lost its state of this pair and
    /// numbers its own IDs from one again, so the receive state starts
    /// over. The own IDs continue: the peer takes them from the first one
    /// it gets, and IDs already issued stay in flight so its receive state
    /// gets no hole, with fresh retries. Unsent stream jobs of its previous
    /// run go; a DONE in flight is sent again ending at its `from`, so it
    /// raises no mark.
    pub fn restart(&mut self, epoch: u32) {
        self.epoch = Some(epoch);
        self.down = false;
        self.credit = INPUT_QUEUE;
        self.through = 0;
        self.window.clear();
        self.resumed = 0;
        self.below.clear();
        self.acks.clear();
        self.queue.retain(|j| matches!(j, Job::Data(_, 0, _)));
        for f in self.flight.values_mut() {
            f.retries = 0;
            f.rto = RTO_INIT;
            if let Msg::Done(_, _, _, from, to) = &mut f.msg {
                *to = *from
            }
        }
    }
    /// Where the own IDs continue for a member that leaves and may return:
    /// the lowest one not acknowledged, else the next. IDs in flight may
    /// have arrived, so the peer may take their reuse as duplicates.
    pub fn continue_at(&self) -> u32 {
        self.flight.keys().next().copied().unwrap_or(self.next)
    }
    /// A fresh peer in `epoch` whose own IDs continue at `next`.
    pub fn continuing(next: u32, epoch: Option<u32>) -> Self {
        Self {
            next,
            epoch,
            ..Self::default()
        }
    }
    pub fn receive(&mut self, n: u32, now: u64) -> Check<bool> {
        if n == 0 {
            return Ok(true);
        }
        if n > self.through.saturating_add(INPUT_QUEUE as u32) {
            return Err("window");
        }
        if self.acks.is_empty() {
            self.due = now + ACK_DELAY
        }
        self.acks.insert(n);
        if n < self.resumed && n >= self.resumed.saturating_sub(INPUT_QUEUE as u32) {
            return Ok(self.below.insert(n));
        }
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
                self.down = true;
                // Retain only issued IDs so recovery cannot leave holes in the receive window.
                for lost in self.flight.values_mut() {
                    lost.retries = 0;
                    lost.rto = RTO_INIT;
                }
                self.queue.clear();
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
            let (msg, done) = match job {
                Job::Data(r, w, offset) => {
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
/// Replay protection for the datagrams of one peer: its highest epoch and,
/// within it, the counters seen in the last REPLAY_WINDOW (WireGuard style).
/// A window restored from a snapshot knows the epoch and the highest
/// counter: every counter at or below it is refused (D-17). A window with
/// no saved state knows nothing: its first datagram may be a captured old
/// one, so, like the first after a restore, it does not count as new.
#[derive(Default)]
pub struct Window {
    epoch: Option<u32>,
    top: u64,
    bits: Vec<u64>,
    restored: bool,
}
impl Window {
    /// The window of a peer whose highest epoch and counter a snapshot
    /// kept: lower epochs and counters at or below it are refused. Without
    /// saved state the first datagram, in any epoch, is not new.
    pub fn restored(saved: Option<(u32, u64)>) -> Self {
        let Some((epoch, top)) = saved else {
            return Self {
                restored: true,
                ..Self::default()
            };
        };
        Self {
            epoch: Some(epoch),
            top,
            bits: vec![u64::MAX; (REPLAY_WINDOW / 64) as usize],
            restored: true,
        }
    }
    pub fn epoch(&self) -> Option<u32> {
        self.epoch
    }
    /// Highest epoch and counter, for the snapshot.
    pub fn saved(&self) -> Option<(u32, u64)> {
        Some((self.epoch?, self.top))
    }
    fn bit(n: u64) -> (usize, u64) {
        let i = n % REPLAY_WINDOW;
        ((i / 64) as usize, 1 << (i % 64))
    }
    /// Record a counter of a datagram with a verified MAC. A lower epoch, a
    /// counter below the window or one already seen is `replay`. Returns
    /// whether the datagram opens a new epoch or raises the highest counter
    /// seen in this run: the first datagram after a restore does not, since
    /// it may have been sent before the last snapshot of a crashed node, and
    /// neither does the first one of a window with no saved state.
    pub fn accept(&mut self, epoch: u32, n: u64) -> Check<bool> {
        if n == 0 || self.epoch.is_some_and(|e| epoch < e) {
            return Err("replay");
        }
        if self.epoch != Some(epoch) {
            *self = Self {
                epoch: Some(epoch),
                top: 0,
                bits: vec![0; (REPLAY_WINDOW / 64) as usize],
                // A known epoch was passed: this one is newer than it.
                restored: self.epoch.is_none() && self.restored,
            };
        }
        let raised = self.mark(n)?;
        Ok(raised && !std::mem::take(&mut self.restored))
    }
    fn mark(&mut self, n: u64) -> Check<bool> {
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
            return Err("replay");
        }
        self.bits[i] |= b;
        Ok(false)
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
        assert_eq!(p.receive(1025, 0), Err("window"));
        assert!(p.receive(2, 0).unwrap());
        assert!(!p.receive(2, 1).unwrap());
        assert!(p.receive(1, 2).unwrap());
        assert_eq!(p.through, 2);
        assert_eq!(p.ack(20, 8), Some(Msg::Ack(vec![(1, 2)], 8)))
    }
    #[test]
    fn resume_keeps_earlier_ids_open() {
        let mut p = Peer::default();
        assert!(p.resume(2000, 0).unwrap());
        assert!(!p.receive(2000, 1).unwrap());
        // IDs sent earlier and arriving later are new once each.
        assert!(p.receive(1999, 2).unwrap());
        assert!(!p.receive(1999, 3).unwrap());
        assert!(p.receive(2000 - INPUT_QUEUE as u32, 4).unwrap());
        assert!(!p.receive(1999 - INPUT_QUEUE as u32, 5).unwrap());
        assert!(p.receive(2001, 6).unwrap());
        assert_eq!(p.through, 2001);
        // A new resume forgets them.
        assert!(p.resume(5000, 7).unwrap());
        assert!(p.receive(1999, 8).is_ok_and(|new| !new));
        assert!(p.receive(4999, 9).unwrap());
    }
    #[test]
    fn a_peer_restart_keeps_the_own_ids() {
        let (_, k) = crate::db::tests::fixture();
        let mut p = Peer::default();
        p.enqueue(crate::db::tests::rec(&k, 1, "a", 10), 0);
        p.finish(7, [1; 16], 3, 9);
        assert_eq!(p.poll(0, 1200).len(), 2);
        p.enqueue(crate::db::tests::rec(&k, 2, "b", 10), 0);
        p.enqueue(crate::db::tests::rec(&k, 3, "c", 10), 5);
        p.finish(5, [1; 16], 0, 3);
        assert!(p.receive(40, 0).unwrap());
        p.restart(9);
        assert_eq!(p.epoch, Some(9));
        // The receive state starts over: the peer numbers from one.
        assert!(p.receive(1, 0).unwrap());
        assert_eq!(p.ack(100, 8), Some(Msg::Ack(vec![(1, 1)], 8)));
        // IDs in flight are sent again, a DONE ending at its start; only
        // the push is left of the queue and continues the own IDs.
        let out = p.poll(5000, 1200);
        assert!(matches!(&out[0].0, Msg::Rec(1, 0, _)));
        assert!(matches!(out[1].0, Msg::Done(2, 7, _, 3, 3)));
        assert_eq!(p.pending(), 3);
        p.acknowledged(5010, &[(1, 2)], 8);
        let out = p.poll(5020, 1200);
        assert_eq!(out.len(), 1);
        assert!(matches!(&out[0].0, Msg::Rec(3, 0, _)));
    }
    #[test]
    fn replay_window() {
        let mut w = Window::default();
        assert_eq!(w.accept(5, 0), Err("replay"));
        assert_eq!(w.accept(5, 10), Ok(true));
        assert_eq!(w.accept(5, 10), Err("replay"));
        // Reordering inside the window is accepted once.
        assert_eq!(w.accept(5, 7), Ok(false));
        assert_eq!(w.accept(5, 7), Err("replay"));
        assert_eq!(w.accept(5, 11), Ok(true));
        assert_eq!(w.accept(5, 9), Ok(false));
        assert_eq!(w.accept(5, 11 + REPLAY_WINDOW - 1), Ok(true));
        assert_eq!(w.accept(5, 10), Err("replay"));
        assert_eq!(w.accept(5, 11), Err("replay"));
        assert_eq!(w.accept(5, 12), Ok(false));
        // A jump beyond the window forgets every older counter.
        assert_eq!(w.accept(5, 10 * REPLAY_WINDOW), Ok(true));
        assert_eq!(w.accept(5, 9 * REPLAY_WINDOW + 1), Ok(false));
        assert_eq!(w.accept(5, 9 * REPLAY_WINDOW), Err("replay"));
        // An old epoch is a replay, a new one starts over.
        assert_eq!(w.accept(4, 10 * REPLAY_WINDOW + 1), Err("replay"));
        assert_eq!(w.accept(6, 1), Ok(true));
        assert_eq!(w.accept(5, 1), Err("replay"));
        assert_eq!(w.accept(6, 1), Err("replay"));
    }
    #[test]
    fn restored_window() {
        let mut w = Window::restored(Some((5, 50)));
        assert_eq!(w.accept(4, 100), Err("replay"));
        assert_eq!(w.accept(5, 0), Err("replay"));
        // Counters the snapshot covers are refused (D-17), and a refused
        // one does not use up the first datagram.
        assert_eq!(w.accept(5, 50), Err("replay"));
        assert_eq!(w.accept(5, 1), Err("replay"));
        // The first datagram above them is taken but does not count as new:
        // it may predate the snapshot of a crash. Only one above it does.
        assert_eq!(w.accept(5, 52), Ok(false));
        assert_eq!(w.accept(5, 52), Err("replay"));
        assert_eq!(w.accept(5, 51), Ok(false));
        assert_eq!(w.accept(5, 53), Ok(true));
        assert_eq!(w.saved(), Some((5, 53)));
        // A jump beyond the window right after a restore still refuses
        // every counter the snapshot covered.
        let mut w = Window::restored(Some((5, 50)));
        assert_eq!(w.accept(5, 50 + REPLAY_WINDOW + 10), Ok(false));
        assert_eq!(w.accept(5, 50), Err("replay"));
        assert_eq!(w.accept(5, 60), Err("replay"));
        // Counters near the top of u64 do not overflow.
        let mut w = Window::default();
        assert_eq!(w.accept(5, u64::MAX), Ok(true));
        assert_eq!(w.accept(5, u64::MAX - 1), Ok(false));
        assert_eq!(w.accept(5, 1), Err("replay"));
        // A newer epoch counts at once.
        let mut w = Window::restored(Some((5, 50)));
        assert_eq!(w.accept(6, 1), Ok(true));
        assert_eq!(w.accept(5, 9), Err("replay"));
        // No saved state: the first datagram, in whatever epoch, is taken
        // but is not new; the next higher one is.
        let mut w = Window::restored(None);
        assert_eq!(w.accept(7, 5), Ok(false));
        assert_eq!(w.accept(7, 5), Err("replay"));
        assert_eq!(w.accept(7, 4), Ok(false));
        assert_eq!(w.accept(7, 6), Ok(true));
        let mut w = Window::restored(None);
        assert_eq!(w.accept(7, 5), Ok(false));
        assert_eq!(w.accept(8, 1), Ok(true));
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
