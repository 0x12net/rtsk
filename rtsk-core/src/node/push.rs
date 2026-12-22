//! Push by interest (PROTOCOL.md, Push): an own new record goes at once,
//! through the reliable queue, only to the members it is pushed to: those
//! whose `_sub` matches it, B for a request `_to/<B>/...`, every member for
//! `_node` and `_sub`. Received records are never forwarded; a manifest the
//! host loads goes to every member of it.
//!
//! Two catch-ups cover what a push misses on the way. Down catch-up: when a
//! member goes down the node remembers the lowest own sequence among its
//! unacknowledged pushes to it, less one (the highest own sequence held if
//! none), and sends it the own records above that it would have been pushed
//! when contact is restored. Interest catch-up: when a member's `_sub`
//! gains filters, the node sends it the own records only the new filters
//! match (the first one since start, or since a manifest added the member,
//! only own records written since), at most once per sync period; one deferred to the end of that
//! period, or while the member is down or has no address, stops at the
//! highest own sequence held when it was deferred, since later writes went
//! by push or go by the down catch-up. Both skip expired records and live
//! in memory only.
use super::*;
use crate::sub;
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct Push {
    /// Per down member: the own sequence above which its down catch-up
    /// starts.
    down: BTreeMap<Id, u64>,
    /// Per member: monotonic milliseconds of its last interest catch-up
    /// (none for a `_sub` restored from the snapshot) and the filters it
    /// was made against.
    pub(super) last: BTreeMap<Id, (Option<u64>, Arc<[String]>)>,
    /// Members whose interest catch-up waits: their `_sub` changed sooner
    /// than a sync period after the last one, or while they were down or
    /// without an address. With the highest own sequence held then, where
    /// it stops.
    due: BTreeMap<Id, u64>,
    /// The highest own sequence held at start, and per member a manifest
    /// added since: a first interest catch-up sends only own records above
    /// it, since earlier ones were pushed by an earlier `_sub` or reach
    /// the member by sync (a new member gets the base by its first sync).
    pub(super) start: u64,
    added: BTreeMap<Id, u64>,
}
impl Push {
    /// A manifest removed members: their state goes.
    pub(super) fn retain(&mut self, members: &BTreeMap<Id, crate::manifest::Member>) {
        self.down.retain(|a, _| members.contains_key(a));
        self.last.retain(|a, _| members.contains_key(a));
        self.due.retain(|a, _| members.contains_key(a));
        self.added.retain(|a, _| members.contains_key(a));
    }
}
impl Node {
    /// Whether the own record `r` is pushed to member `a`.
    pub(super) fn pushed(&self, a: Id, r: &Record) -> bool {
        #[cfg(test)]
        if self.everyone {
            return true;
        }
        matches!(r.path.as_str(), "_node" | "_sub") || self.subscribed(a, r.author, &r.path)
    }
    /// Queue `r` to `a` if it has an address; a down member drops it.
    fn queue(&mut self, a: Id, r: &Record) {
        if self.addr(a).is_some() {
            let p = self.net.peers.entry(a).or_default();
            p.prune(&self.db);
            p.enqueue(r.clone(), true);
        }
    }
    /// Push the own new record `r` to the members it is pushed to.
    pub(super) fn broadcast(&mut self, r: &Record) {
        for a in self.peers() {
            if self.pushed(a, r) {
                self.queue(a, r);
                self.flush(a)
            }
        }
    }
    /// Push a manifest the host loaded to every member of it.
    pub(super) fn push_manifest(&mut self, r: &Record) {
        for a in self.peers() {
            self.queue(a, r);
            self.flush(a)
        }
    }
    /// The own records held, unexpired, in sequence order, above `from`.
    fn own_above(&self, from: u64) -> Vec<Record> {
        let own = self.db.own;
        let Some(index) = self.db.index.get(&own) else {
            return vec![];
        };
        index
            .range(from.saturating_add(1)..)
            .filter_map(|(s, p)| self.db.get(own, p).filter(|r| r.seq == *s))
            .filter(|r| r.expires > self.unix)
            .cloned()
            .collect()
    }
    /// Members a manifest added: a first interest catch-up of each starts
    /// above the highest own sequence held now.
    pub(super) fn push_added(&mut self, before: &BTreeSet<Id>) {
        let high = self.own_high();
        for a in self.db.members.keys() {
            if !before.contains(a) {
                self.push.added.insert(*a, high);
            }
        }
    }
    /// The highest own sequence held, zero for none.
    pub(super) fn own_high(&self) -> u64 {
        (self.db.index.get(&self.db.own))
            .and_then(|m| m.last_key_value())
            .map_or(0, |(s, _)| *s)
    }
    /// Member `a` went down: remember where its down catch-up starts.
    pub(super) fn push_down(&mut self, a: Id) {
        let lowest = self.net.peers.get_mut(&a).and_then(|p| p.lowest.take());
        let from = match lowest {
            Some(s) => s.saturating_sub(1),
            None => self.own_high(),
        };
        self.push.down.insert(a, from);
    }
    /// Contact with `a` is restored: queue its down catch-up. The caller
    /// or the next tick flushes.
    pub(super) fn push_up(&mut self, a: Id) {
        let Some(from) = self.push.down.remove(&a) else {
            return;
        };
        for r in self.own_above(from) {
            if self.pushed(a, &r) {
                self.queue(a, &r)
            }
        }
    }
    /// A `_sub` of member `m` was stored: its interest catch-up, now or
    /// once a sync period has passed since the last one.
    pub(super) fn push_interest(&mut self, m: Id) {
        if m == self.db.own || !self.db.members.contains_key(&m) {
            return;
        }
        let period = self.db.manifest.sync_period() * 1000;
        let high = self.own_high();
        if let Some((Some(t), _)) = self.push.last.get(&m)
            && self.now < t + period
        {
            self.push.due.insert(m, high);
            return;
        }
        self.catch_up(m, high)
    }
    /// The interest catch-up of `m` up to the own sequence `to`. A member
    /// that is down or has no address keeps it due, with its filters of
    /// the last catch-up.
    fn catch_up(&mut self, m: Id, to: u64) {
        let down = self.net.peers.get(&m).is_some_and(|p| p.down);
        if down || self.addr(m).is_none() {
            self.push.due.insert(m, to);
            return;
        }
        self.push.due.remove(&m);
        let new = self.filters(m);
        // Without a `_sub` of m held before (none in the snapshot, or m
        // added since), the catch-up starts above the own sequence held at
        // start or when m was added.
        let (old, from) = match self.push.last.insert(m, (Some(self.now), new.clone())) {
            Some((_, l)) => (l, 0),
            // A node without its seq file writes nothing yet: what it
            // holds of its own came back by sync.
            None if self.lost => (Arc::from([]), self.own_high()),
            None => (
                Arc::from([]),
                self.push.added.get(&m).copied().unwrap_or(self.push.start),
            ),
        };
        let any = |l: &[String], r: &Record| l.iter().any(|f| sub::matches(f, r.author, &r.path));
        let mut sent = false;
        for r in self.own_above(from) {
            if r.seq > to {
                break;
            }
            if any(&new, &r) && !any(&old, &r) {
                self.queue(m, &r);
                sent = true
            }
        }
        if sent {
            self.flush(m)
        }
    }
    /// The filters of the `_sub` of `m` held now, none if expired.
    pub(super) fn filters(&self, m: Id) -> Arc<[String]> {
        match self.db.get(m, "_sub") {
            Some(r) if r.expires > self.unix => sub::parse(r.value()).unwrap_or_default().into(),
            _ => Arc::from([]),
        }
    }
    /// Interest catch-ups whose sync period has passed.
    pub(super) fn push_tick(&mut self) {
        let period = self.db.manifest.sync_period() * 1000;
        let ready: Vec<(Id, u64)> = (self.push.due.iter())
            .filter(|(m, _)| {
                self.push
                    .last
                    .get(*m)
                    .is_none_or(|(t, _)| t.is_none_or(|t| self.now >= t + period))
            })
            .map(|(m, to)| (*m, *to))
            .collect();
        for (m, to) in ready {
            self.catch_up(m, to)
        }
    }
}
#[cfg(test)]
#[path = "push_tests.rs"]
mod tests;
