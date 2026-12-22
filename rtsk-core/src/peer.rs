//! Delivery to one member within one session: sliding receive window,
//! delayed acknowledgements and congestion control. A new session starts
//! it over ([`Peer::renew`]).
use crate::{consts::*, id::*, record::*, tree::Path, wire::*};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
struct Description {
    vertex: Path,
    after: Vec<u8>,
    bytes: usize,
    rebuilt: bool,
}
struct Flight {
    msg: Msg,
    /// The original range, kept even when only filling a gap.
    job: Option<Job>,
    /// A fragment kept across a down state only to fill its ID: the rest
    /// of its record may be gone, so the record does not count as held.
    cut: bool,
    /// Kept across a down state: the next send is not the first one, so
    /// the ACK gives no RTT sample.
    kept: bool,
    time: u64,
    rto: u64,
    retries: u8,
}
/// A record, whether it is a push, its byte range and whether sending
/// has started (also true for re-cut ranges starting at zero).
#[derive(Clone)]
struct Job(Record, bool, std::ops::Range<usize>, bool);
impl Job {
    fn fragment(&self, n: u32) -> Msg {
        let Job(r, _, range, _) = self;
        Msg::Frag(
            n,
            r.hash,
            r.raw.len() as u32,
            range.start as u32,
            r.raw[range.clone()].to_vec(),
        )
    }
}
pub struct Peer {
    pub down: bool,
    /// The lowest sequence among the pushes not acknowledged when contact
    /// was last lost, the manifest aside: where the down catch-up starts.
    pub lowest: Option<u64>,
    pub srtt: u64,
    variance: u64,
    grow: u64,
    cwnd: usize,
    /// No datagram in flight is larger.
    mtu: usize,
    credit: usize,
    next: u32,
    flight: BTreeMap<u32, Flight>,
    /// SYNC frames, numbered when queued; they go ahead of records.
    syncs: VecDeque<Msg>,
    /// DESC context follows the reply ID from queue to flight until ACK.
    descriptions: BTreeMap<u32, Description>,
    queue: VecDeque<Job>,
    through: u32,
    window: BTreeSet<u32>,
    acks: BTreeSet<u32>,
    due: u64,
    /// Queued jobs and datagrams in flight, cut-off fragments aside, by
    /// record hash: `holds` and `enqueue` without a scan of the queue.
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
            mtu: MTU_MIN,
            credit: INPUT_QUEUE,
            next: 1,
            flight: Default::default(),
            syncs: Default::default(),
            descriptions: Default::default(),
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
        self.queue.retain(|Job(r, _, _, started)| {
            let keep = *started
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
    #[cfg(test)]
    pub(crate) fn first_in_flight(&self) -> u32 {
        *self.flight.keys().next().unwrap()
    }
    /// SYNC frames queued or in flight.
    pub(crate) fn syncing(&self) -> usize {
        let flight = self.flight.values();
        self.syncs.len() + flight.filter(|f| matches!(f.msg, Msg::Sync(..))).count()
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
        self.queue.retain(|Job(old, _, _, started)| {
            let keep = *started || r.author != old.author || r.path != old.path;
            if !keep {
                release(held, &old.hash)
            }
            keep
        });
        hold(&mut self.held, r.hash);
        let len = r.raw.len();
        self.queue.push_back(Job(r, push, 0..len, false))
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
    pub(crate) fn description(
        &mut self,
        query: u32,
        vertex: Path,
        after: Vec<u8>,
        (op, bytes): (Op, usize),
    ) {
        // A reply can be queued before the first poll at the larger MTU.
        self.mtu = self.mtu.max(bytes);
        let n = self.sync(query, op);
        self.descriptions.insert(
            n,
            Description {
                vertex,
                after,
                bytes,
                rebuilt: false,
            },
        );
    }
    /// A new session with the member: the delivery state of the previous
    /// one goes (receive state, acknowledgements, datagrams in flight, SYNC
    /// frames, records sent by sync) and IDs start at one. Direct pushes
    /// not yet acknowledged are queued again, in their order.
    pub fn renew(&mut self) {
        let old = std::mem::take(self);
        let flight = old
            .flight
            .into_values()
            .filter_map(|f| f.job)
            .filter_map(|Job(r, push, ..)| push.then_some(r));
        let queued = (old.queue.into_iter()).filter_map(|Job(r, push, ..)| push.then_some(r));
        for r in flight.chain(queued) {
            self.enqueue(r, true)
        }
    }
    /// Contact is lost: unsent records go; datagrams already numbered stay
    /// with fresh retries, so a datagram of the same session that restores
    /// contact leaves no hole in the peer's receive window. A record in
    /// flight as fragments no longer counts as held: the rest of it went
    /// with the queue or with the peer's assembly, so the down catch-up
    /// sends it whole (D-29).
    pub fn lose(&mut self) {
        self.down = true;
        let flight = self
            .flight
            .values()
            .filter_map(|f| f.job.as_ref())
            .filter_map(|Job(r, push, ..)| push.then_some(r));
        let queued = (self.queue.iter()).filter_map(|Job(r, push, ..)| push.then_some(r));
        self.lowest = (flight.chain(queued))
            .filter(|r| r.path != "_manifest")
            .map(|r| r.seq)
            .min();
        for f in self.flight.values_mut() {
            f.retries = 0;
            f.kept = true;
            f.rto = RTO_INIT;
            if let (Msg::Frag(..), Some(Job(r, ..)), false) = (&f.msg, &f.job, f.cut) {
                f.cut = true;
                release(&mut self.held, &r.hash)
            }
        }
        for Job(r, ..) in std::mem::take(&mut self.queue) {
            release(&mut self.held, &r.hash)
        }
    }
    pub(crate) fn fresh(&self, n: u32) -> bool {
        n > self.through
            && n <= self.through.saturating_add(INPUT_QUEUE as u32)
            && !self.window.contains(&n)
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
            if let (Some(Job(r, ..)), false) = (&f.job, f.cut) {
                release(held, &r.hash)
            }
            let rebuilt = self.descriptions.remove(&n).is_some_and(|d| d.rebuilt);
            if f.retries == 0 && !f.kept && !rebuilt {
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
    /// Skipping an ID stalls the receive window. Fill every gap with
    /// one byte from the same record so we need only one assembly slot.
    /// A late ACK may refer to the original, so every byte goes again
    /// under fresh IDs. The old flights keep their original push state.
    fn recut(&mut self, mtu: usize, now: u64, rto: u64, out: &mut Vec<(Msg, bool)>) {
        let mut recut: Vec<Job> = vec![];
        let mut first: Option<Job> = None;
        for (&n, f) in &mut self.flight {
            let Some(job) = &f.job else { continue };
            let size = match &f.msg {
                Msg::Rec(..) => HEADER + 8 + job.2.len(),
                Msg::Frag(_, _, _, _, data) => FRAG_HEADER + data.len(),
                _ => unreachable!(),
            };
            if size <= mtu {
                continue;
            }
            // The down catch-up already sends the record of a cut-off
            // fragment: only its ID needs a filler.
            if !f.cut {
                hold(&mut self.held, job.0.hash);
                recut.push(job.clone());
            }
            let Job(r, _, range, _) = &*first.get_or_insert_with(|| job.clone());
            f.msg = Msg::Frag(
                n,
                r.hash,
                r.raw.len() as u32,
                range.start as u32,
                vec![r.raw[range.start]],
            );
            f.time = now;
            f.rto = rto;
            f.retries = 1;
            out.push((f.msg.clone(), true));
        }
        for job in recut.into_iter().rev() {
            self.queue.push_front(job);
        }
    }
    fn rto(&self) -> u64 {
        if self.srtt == 0 {
            RTO_INIT
        } else {
            (self.srtt + 4 * self.variance).clamp(RTO_MIN, RTO_MAX)
        }
    }
    /// Rebuild a whole answer under its original ID. Either version can
    /// be acknowledged, so even the first send gives no timing sample.
    pub(crate) fn rebuild(
        &mut self,
        now: u64,
        mtu: usize,
        describe: impl Fn(&Path, &[u8]) -> (Op, usize),
    ) -> Vec<(Msg, bool)> {
        let mut out = vec![];
        if self.descriptions.is_empty() || mtu >= self.mtu {
            return out;
        }
        let rto = self.rto();
        let mut replace = |msg: &mut Msg| {
            let Msg::Sync(n, _, op) = msg else {
                return false;
            };
            let Some(d) = self.descriptions.get_mut(n) else {
                return false;
            };
            if d.bytes <= mtu {
                return false;
            }
            (*op, d.bytes) = describe(&d.vertex, &d.after);
            d.rebuilt = true;
            true
        };
        for msg in &mut self.syncs {
            replace(msg);
        }
        for f in self.flight.values_mut() {
            if replace(&mut f.msg) {
                f.time = now;
                f.rto = rto;
                f.retries = 0;
                out.push((f.msg.clone(), true));
            }
        }
        out
    }
    /// [`Peer::poll`] while the route MTU is not known yet: new records go
    /// at MTU_MIN and what is in flight stays as it is until the answer.
    pub(crate) fn poll_unprobed(&mut self, now: u64) -> Vec<(Msg, bool)> {
        let flight = self.mtu;
        self.mtu = MTU_MIN;
        let out = self.poll(now, MTU_MIN);
        self.mtu = flight;
        out
    }
    pub fn poll(&mut self, now: u64, mtu: usize) -> Vec<(Msg, bool)> {
        let mut out = vec![];
        if self.down {
            return out;
        }
        let rto = self.rto();
        let mut loss = false;
        if mtu < self.mtu {
            self.recut(mtu, now, rto, &mut out);
        }
        self.mtu = mtu;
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
            let (n, msg, job) = if let Some(m) = self.syncs.pop_front() {
                (m.number().unwrap(), m, None)
            } else {
                let Some(Job(r, push, range, started)) = self.queue.front_mut() else {
                    break;
                };
                let n = self.next;
                self.next = n.wrapping_add(1).max(1);
                *started = true;
                let whole =
                    range.start == 0 && range.end == r.raw.len() && r.raw.len() + HEADER + 8 <= mtu;
                let end = if whole {
                    range.end
                } else {
                    (range.start + mtu - FRAG_HEADER).min(range.end)
                };
                let job = Job(r.clone(), *push, range.start..end, true);
                let msg = if whole {
                    Msg::Rec(n, vec![r.raw.to_vec()])
                } else {
                    job.fragment(n)
                };
                range.start = end;
                if range.start == range.end {
                    self.queue.pop_front();
                } else {
                    hold(&mut self.held, r.hash);
                }
                (n, msg, Some(job))
            };
            self.flight.insert(
                n,
                Flight {
                    msg: msg.clone(),
                    job,
                    cut: false,
                    kept: false,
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
    /// The first fragment made it before the drop. Its ACK arrives
    /// after the split, so the peer ignores the shortened retry.
    #[test]
    fn a_late_ack_does_not_release_recut_ranges() {
        let (_, k) = fixture();
        let r = Record::sign(
            &k,
            1,
            Write {
                path: "big",
                value: &vec![42; VALUE_MAX],
                props: &[],
                flags: 0,
                expires: 100,
            },
        )
        .unwrap();
        let mut p = Peer {
            cwnd: 32,
            ..Default::default()
        };
        p.enqueue(r.clone(), false);
        let mut rx = Peer::default();
        let mut parts = crate::frag::Assemblies::default();
        let first = p.poll(0, MTU_MAX).remove(0).0;
        assert!(rx.receive(1, 0).unwrap());
        assert!(parts.push(r.author, 0, &first).unwrap().is_none());
        let mut sent = p.poll(1, 700);
        p.acknowledged(2, &[(1, 1)], 8);
        assert!(p.holds(&r.hash));
        let mut complete = None;
        for t in 3..400 {
            for (m, _) in sent {
                let n = m.number().unwrap();
                if rx.receive(n, t).unwrap() {
                    if let Some(raw) = parts.push(r.author, t, &m).unwrap() {
                        complete = Some(raw);
                    }
                    p.acknowledged(t, &[(n, 1)], 8);
                }
            }
            sent = p.poll(t, 700);
        }
        assert_eq!(complete.as_deref(), Some(r.raw.as_ref()));
        assert!(!p.holds(&r.hash));
        assert_eq!(p.pending(), 0);
    }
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
    /// queueing, replacement, fragments, re-cuts, acknowledgements, loss
    /// and a new session.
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
                if let (Some(Job(r, ..)), false) = (&f.job, f.cut) {
                    *scan.entry(r.hash).or_default() += 1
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
        let mut recuts = 0;
        for round in 0..12u64 {
            for i in 0..5 {
                p.enqueue(rec(&k, seq, &format!("t{i}"), 10), round % 2 == 0);
                seq += 1;
            }
            p.enqueue(big(seq, "big"), false);
            seq += 1;
            check(&p);
            for (i, mtu) in [1200, 600, MTU_MIN].into_iter().enumerate() {
                let before = fillers(&p).len();
                p.poll(round * 100 + i as u64, mtu);
                check(&p);
                recuts += fillers(&p).len() - before;
            }
            // The older half arrives. The window stays wide enough to hold
            // whole records, fragments and fillers at once.
            let half = p.flight.len() / 2;
            let ids: Vec<_> = p.flight.keys().take(half).map(|n| (*n, 1)).collect();
            p.acknowledged(round * 100 + 10, &ids, 64);
            p.cwnd = 16;
            check(&p);
            if round % 4 == 3 {
                p.lose();
                check(&p);
                p.down = false;
            }
        }
        assert!(recuts > 12, "{recuts}");
        p.renew();
        check(&p);
        p.poll(2000, 1200);
        p.poll(2001, 600);
        check(&p);
    }
    /// A record of `len` raw bytes. Only delivery reads it.
    fn sized(k: &ed25519_dalek::SigningKey, seq: u64, path: &str, len: usize) -> Record {
        let mut r = rec(k, seq, path, 10);
        let mut raw = r.raw.to_vec();
        raw.resize(len, seq as u8);
        r.raw = raw.into();
        r
    }
    fn wide(cwnd: usize) -> Peer {
        Peer {
            cwnd,
            ..Default::default()
        }
    }
    fn fillers(p: &Peer) -> Vec<u32> {
        (p.flight.iter())
            .filter(|(_, f)| matches!(&f.msg, Msg::Frag(.., d) if d.len() == 1))
            .map(|(n, _)| *n)
            .collect()
    }
    /// Queued pushes as (sequence, range).
    fn queued(p: &Peer) -> Vec<(u64, std::ops::Range<usize>)> {
        (p.queue.iter())
            .map(|Job(r, _, range, _)| (r.seq, range.clone()))
            .collect()
    }
    /// Deliver everything `p` sends at `mtu` until it has nothing left;
    /// the bytes of each record that arrived, by hash.
    fn deliver(p: &mut Peer, mtu: usize) -> BTreeMap<Id, Vec<u8>> {
        let mut parts: BTreeMap<Id, (Vec<u8>, Vec<bool>)> = BTreeMap::new();
        let mut rx = Peer {
            through: p.flight.keys().next().unwrap_or(&p.next) - 1,
            ..Default::default()
        };
        for t in (10_000..).step_by(20).take(2000) {
            for (m, _) in p.poll(t, mtu) {
                let n = m.number().unwrap();
                if rx.receive(n, t).unwrap() {
                    let (h, total, start, data) = match m {
                        Msg::Rec(_, mut l) => {
                            let raw = l.remove(0);
                            let seen = (p.flight[&n].job.as_ref()).unwrap().0.hash;
                            (seen, raw.len(), 0, raw)
                        }
                        Msg::Frag(_, h, total, start, d) => (h, total as usize, start as usize, d),
                        m => panic!("{m:?}"),
                    };
                    let (bytes, seen) =
                        (parts.entry(h)).or_insert_with(|| (vec![0; total], vec![false; total]));
                    bytes[start..start + data.len()].copy_from_slice(&data);
                    seen[start..start + data.len()].fill(true);
                }
                p.acknowledged(t, &[(n, 1)], 64);
            }
            if p.pending() == 0 {
                break;
            }
        }
        assert_eq!(p.pending(), 0);
        assert!(p.held.is_empty());
        // No hole in the receive window: every ID was sent.
        assert!(rx.window.is_empty());
        (parts.into_iter())
            .filter(|(_, (_, seen))| seen.iter().all(|x| *x))
            .map(|(h, (b, _))| (h, b))
            .collect()
    }
    /// Everything in flight is lost at each size. The fillers of the first
    /// drop fit the second one and stay; its fragments are cut again.
    #[test]
    fn two_drops_in_a_row_recut_twice() {
        let (_, k) = fixture();
        let mut p = wide(16);
        let list = [
            sized(&k, 1, "a", 1000),
            sized(&k, 2, "b", 3000),
            sized(&k, 3, "c", 500),
        ];
        for r in &list {
            p.enqueue(r.clone(), true);
        }
        assert_eq!(p.poll(0, 1200).len(), 5);
        p.poll(1, 800);
        let first = fillers(&p);
        assert_eq!(first, [1, 2, 3, 4]);
        assert!(p.flight.len() > 5);
        p.poll(2, MTU_MIN);
        let second = fillers(&p);
        assert!(second.starts_with(&first) && second.len() > first.len());
        let got = deliver(&mut p, MTU_MIN);
        for r in &list {
            assert_eq!(got[&r.hash], r.raw.as_ref());
        }
    }
    /// The route recovers while re-cut ranges wait: they go on at the
    /// larger size, and the fillers stay as they are.
    #[test]
    fn a_drop_and_a_rise_deliver_every_byte() {
        let (_, k) = fixture();
        for rise in [900, 1200, MTU_MAX] {
            let mut p = wide(4);
            let list = [sized(&k, 1, "a", 1000), sized(&k, 2, "b", 9000)];
            for r in &list {
                p.enqueue(r.clone(), true);
            }
            assert_eq!(p.poll(0, 1200).len(), 4);
            p.poll(1, 600);
            // The window is full of fillers, all ranges wait.
            assert_eq!(fillers(&p), [1, 2, 3, 4]);
            assert_eq!(p.flight.len(), 4);
            let got = deliver(&mut p, rise);
            for r in &list {
                assert_eq!(got[&r.hash], r.raw.as_ref());
            }
        }
    }
    /// Fillers and re-cut jobs of five records, 2 and 4 of them sent by
    /// sync, at the state both tests below start from.
    fn recut_peer() -> (Peer, Vec<Record>) {
        let (_, k) = fixture();
        let mut p = wide(8);
        let list: Vec<_> = (1..=5)
            .map(|i| {
                sized(
                    &k,
                    i + 10,
                    &format!("t{i}"),
                    if i == 3 { 3000 } else { 1000 },
                )
            })
            .collect();
        for (i, r) in list.iter().enumerate() {
            p.enqueue(r.clone(), i % 2 == 0);
        }
        p.poll(0, 1200);
        p.acknowledged(1, &[(1, 1)], 64);
        p.poll(2, 600);
        assert_eq!(fillers(&p), [2, 3, 4, 5, 6, 7]);
        // One re-cut fragment is in flight, the rest of the ranges wait.
        assert!(p.flight.len() > 6 && !p.queue.is_empty());
        (p, list)
    }
    #[test]
    fn a_new_session_queues_each_recut_push_once() {
        let (mut p, _) = recut_peer();
        p.renew();
        assert_eq!(queued(&p), [(13, 0..3000), (15, 0..1000)]);
        assert_eq!(p.held.len(), 2);
        assert!(p.held.values().all(|n| *n == 1));
    }
    #[test]
    fn lost_contact_keeps_the_lowest_recut_push() {
        for renew in [false, true] {
            let (mut p, list) = recut_peer();
            p.lose();
            assert_eq!(p.lowest, Some(13));
            assert!(p.queue.is_empty() && !p.flight.is_empty());
            // Contact is back: the down catch-up queues both pushes once,
            // in the old session next to the fillers or in a new one.
            p.down = false;
            if renew {
                p.renew();
            }
            for r in [&list[2], &list[4]] {
                p.enqueue(r.clone(), true);
                p.enqueue(r.clone(), true);
            }
            assert_eq!(queued(&p), [(13, 0..3000), (15, 0..1000)]);
            let got = deliver(&mut p, 600);
            for r in [&list[2], &list[4]] {
                assert_eq!(got[&r.hash], r.raw.as_ref());
            }
        }
    }
    /// A fragment kept across a down state is cut to a filler when the MTU
    /// drops; its record is not queued again from it.
    #[test]
    fn a_cut_off_fragment_shrinks_to_a_filler() {
        let (_, k) = fixture();
        let mut p = wide(4);
        p.enqueue(sized(&k, 1, "a", 9000), true);
        p.poll(0, 1200);
        p.lose();
        assert!(p.held.is_empty());
        p.down = false;
        let out = p.poll(1, 600);
        assert_eq!(fillers(&p), [1, 2, 3, 4]);
        assert_eq!(out.len(), 4);
        assert!(p.queue.is_empty() && p.held.is_empty());
    }
    /// Fragments of more records than a receiver assembles at once are
    /// cut off, then the MTU drops: one record serves all fillers.
    #[test]
    fn fillers_of_cut_off_fragments_share_one_record() {
        let (_, k) = fixture();
        let mut p = wide(32);
        for i in 1..=2 * REASSEMBLY_PER_PEER as u64 {
            p.enqueue(sized(&k, i, &i.to_string(), 2000), true);
        }
        p.poll(0, 1200);
        p.lose();
        p.down = false;
        p.poll(1, 600);
        let all = fillers(&p);
        assert_eq!(all.len(), 4 * REASSEMBLY_PER_PEER);
        let hashes: BTreeSet<Id> = (all.iter())
            .map(|n| match &p.flight[n].msg {
                Msg::Frag(_, h, ..) => *h,
                m => panic!("{m:?}"),
            })
            .collect();
        assert_eq!(hashes.len(), 1);
        assert!(p.queue.is_empty() && p.held.is_empty());
    }
    #[test]
    fn a_lost_filler_reaches_retries() {
        let (_, k) = fixture();
        let mut p = wide(1);
        p.enqueue(sized(&k, 7, "a", 1000), true);
        p.poll(0, 1200);
        let out = p.poll(1, 600);
        assert_eq!(out.len(), 1);
        assert_eq!(fillers(&p), [1]);
        // The filler counts as the first retry.
        for i in 1..RETRIES as u64 {
            let out = p.poll(i * 4000, 600);
            assert!(matches!(out[0], (Msg::Frag(1, ..), true)) && !p.down);
        }
        assert!(p.poll(RETRIES as u64 * 4000, 600).is_empty());
        assert!(p.down);
        assert_eq!(p.lowest, Some(7));
    }
    /// Neither a filler nor a datagram kept across a down state measures
    /// the route: their ACK may answer an earlier copy.
    #[test]
    fn repeated_datagrams_give_no_rtt_sample() {
        let (_, k) = fixture();
        let mut p = wide(1);
        p.enqueue(sized(&k, 1, "a", 1000), true);
        p.poll(0, 1200);
        p.poll(1, 600);
        p.acknowledged(5000, &[(1, 1)], 64);
        assert_eq!((p.srtt, p.cwnd), (0, 1));
        // The first send of a re-cut fragment does.
        p.poll(5000, 600);
        p.acknowledged(5030, &[(2, 1)], 64);
        assert_eq!(p.srtt, 30);
        p.poll(5030, 600);
        p.lose();
        p.down = false;
        p.acknowledged(60_000, &[(3, 1)], 64);
        assert_eq!(p.srtt, 30);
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
    fn rebuilt_replies_keep_the_cursor_and_restart_retries_without_sampling() {
        let mut p = Peer::default();
        let v = vec![vec![2; 16]];
        let after = b"last".to_vec();
        p.description(
            7,
            v.clone(),
            after.clone(),
            (
                Op::Node(true, None, vec![(vec![1; 64], [3; 16]); 10]),
                SYNC_HEADER + 2 + 810,
            ),
        );
        p.poll(0, 1200);
        p.poll(RTO_INIT, 1200);
        let small = Op::Node(false, None, vec![]);
        let out = p.rebuild(600, MTU_MIN, |path, cursor| {
            assert_eq!(path, &v);
            assert_eq!(cursor, after);
            (small.clone(), SYNC_HEADER + 2)
        });
        assert_eq!(out, [(Msg::Sync(1, 7, small), true)]);
        assert_eq!(p.flight[&1].retries, 0);
        p.acknowledged(650, &[(1, 1)], 8);
        assert_eq!(p.srtt, 0);
        assert!(p.descriptions.is_empty());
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
