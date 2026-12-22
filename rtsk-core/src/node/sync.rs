//! Sync by the path hash tree (PROTOCOL.md, Sync): the dialog this node
//! runs as initiator with one partner at a time, the replies it gives as
//! responder, the choice of partner and the sync times, the refusal memory
//! and the wait of a node that lost its seq file.
//!
//! The initiator decides both directions: it asks for the records it lacks
//! or holds older and sends those the responder lacks or holds older. The
//! responder only answers, each DESC once and each record once per sync,
//! and never asks. The rest of the node reaches this state through
//! `sync_msg` for SYNC frames, `sync_tick` on the timer, `sync_acked` for
//! acknowledgements, `sync_ready` when a session is confirmed, `sync_lost`
//! when a member goes down or changes its session, `sync_manifest` when a
//! manifest is installed, and `refuse` for records refused on arrival.
use super::Node;
use crate::{
    consts::*,
    db::Topic,
    id::*,
    record::*,
    tree::{Path, join, topic},
    wire::*,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[derive(Clone, Debug, PartialEq)]
enum Query {
    Open,
    Desc(Path, Vec<u8>),
    Want(Path, bool),
}
/// The sync this node runs as initiator.
struct Run {
    peer: Id,
    start: u64,
    /// OPEN went out: the session with the partner was confirmed.
    opened: bool,
    /// The manifests differed at this monotonic time; the sync waits for
    /// one side to install the other's.
    manifest: Option<u64>,
    reopened: bool,
    /// Unanswered queries by msg_id, with the time they were queued.
    open: BTreeMap<u32, (Query, u64)>,
    todo: VecDeque<Query>,
    queries: usize,
    /// Every (vertex, after) asked or queued by DESC: the responder answers
    /// each once per sync.
    asked: BTreeSet<(Path, Vec<u8>)>,
    /// A query was left out at SYNC_QUERIES: the sync ends incomplete.
    cut: bool,
    /// A lost seq file: the own author vertex was queued first, and
    /// whether a query under it was left out.
    own: bool,
    own_cut: bool,
    /// Records sent in this sync.
    records: BTreeSet<Id>,
    /// The records sent in this sync that may still be queued, in order.
    waiting: VecDeque<Id>,
}
/// The sync a member runs with this node as responder.
#[derive(Default)]
struct Answer {
    queries: usize,
    descs: BTreeSet<(Path, Vec<u8>)>,
    topics: BTreeSet<Topic>,
    /// Answered WANTs whose records may still be queued: query and hashes.
    dones: Vec<(u32, VecDeque<Id>)>,
}
/// Refused records by hash, with their topic and the Unix second until
/// which they are not asked again; indexed by topic and by that time.
#[derive(Default)]
pub(super) struct Refused {
    by_hash: BTreeMap<Id, (Path, u64)>,
    by_path: BTreeSet<(Path, Id)>,
    by_time: BTreeSet<(u64, Id)>,
}
impl Refused {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_hash.len()
    }
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }
    fn clear(&mut self) {
        *self = Self::default()
    }
    fn remove(&mut self, h: &Id) {
        if let Some((p, t)) = self.by_hash.remove(h) {
            self.by_path.remove(&(p, *h));
            self.by_time.remove(&(t, *h));
        }
    }
    /// Entries whose time ended by `unix` go.
    fn expire(&mut self, unix: u64) {
        while let Some(&(t, h)) = self.by_time.first()
            && t <= unix
        {
            self.remove(&h)
        }
    }
    /// Remember `h` at topic `p` until `until`; when full, the entry whose
    /// time ends first gives way.
    fn insert(&mut self, h: Id, p: Path, until: u64) {
        self.remove(&h);
        if self.by_hash.len() >= REFUSED_MAX
            && let Some(&(_, first)) = self.by_time.first()
        {
            self.remove(&first)
        }
        self.by_path.insert((p.clone(), h));
        self.by_time.insert((until, h));
        self.by_hash.insert(h, (p, until));
    }
    fn holds(&self, h: &Id, unix: u64) -> bool {
        self.by_hash.get(h).is_some_and(|(_, t)| *t > unix)
    }
    /// The memory holds a record at or under vertex `v`: the topics with
    /// that prefix are one range of the index.
    fn under(&self, v: &[Vec<u8>], unix: u64) -> bool {
        use std::ops::Bound::*;
        (self
            .by_path
            .range((Included((v.to_vec(), [0; 16])), Unbounded)))
        .take_while(|(p, _)| p.starts_with(v))
        .any(|(_, h)| self.holds(h, unix))
    }
}
pub(super) struct Sync {
    run: Option<Run>,
    answers: BTreeMap<Id, Answer>,
    /// The last OPEN of each member answered without busy and with equal
    /// manifests, monotonic.
    opened: BTreeMap<Id, u64>,
    /// The last acknowledgement or fresh numbered datagram of each member:
    /// it restarts query timeouts.
    heard: BTreeMap<Id, u64>,
    /// When the own manifest was last queued to each member for an OPEN
    /// claiming an older one, monotonic.
    manifested: BTreeMap<Id, u64>,
    /// A sync this node started has completed.
    pub(super) first: bool,
    /// The next sync time, or before the first complete sync the next
    /// attempt; the next handshake round with down members.
    due: u64,
    reconnect: u64,
    times: u64,
    /// Members tried since the last sync time.
    tried: BTreeSet<Id>,
    rng: u64,
    pub(super) refused: Refused,
}
impl Sync {
    pub(super) fn new(seed: &[u8; 32], now: u64) -> Self {
        Self {
            run: None,
            answers: Default::default(),
            opened: Default::default(),
            heard: Default::default(),
            manifested: Default::default(),
            first: false,
            due: now,
            reconnect: now,
            times: 0,
            tried: Default::default(),
            rng: u64::from_be_bytes(seed[4..12].try_into().unwrap()) | 1,
            refused: Default::default(),
        }
    }
    /// A number from the seed (xorshift).
    fn draw(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }
    /// WANTs of `a` answered but not yet DONE.
    pub(super) fn wanted(&self, a: Id) -> usize {
        self.answers.get(&a).map_or(0, |x| x.dones.len())
    }
}
/// Drop the hashes at the front that `p` no longer holds: what remains,
/// if anything, starts with one still queued or in flight.
fn gone(hs: &mut VecDeque<Id>, p: &crate::peer::Peer) {
    while hs.front().is_some_and(|h| !p.holds(h)) {
        hs.pop_front();
    }
}
/// Query `q` is about the vertex of author `a` or below it.
fn under(q: &Query, a: &Id) -> bool {
    match q {
        Query::Open => false,
        Query::Desc(v, _) | Query::Want(v, _) => v.first().is_some_and(|s| s[..] == a[..]),
    }
}
/// Whether version `(s, h)` is newer than `(t, g)`: a larger sequence or
/// serial, at an equal one the smaller hash.
fn newer(s: u64, h: &Id, t: u64, g: &Id) -> bool {
    s > t || s == t && h < g
}
enum End {
    Complete,
    Incomplete,
    Failed,
}
impl Node {
    /// The sync period of the installed manifest, in milliseconds.
    fn period(&self) -> u64 {
        self.db.manifest.sync_period() * 1000
    }
    /// A sync this node started has completed since its start.
    pub fn synced(&self) -> bool {
        self.sync.first
    }
    /// The root hash of the own tree.
    pub fn tree_root(&self) -> Id {
        self.db.tree.root()
    }
    /// A record received by push or sync was refused for `e`: it is not
    /// asked for again until it expires, or for one sync period if
    /// refused as `quota` or `future`, and at most TTL_MAX + CLOCK_SKEW.
    /// A refusal decided before the signature is checked (`member`, `dup`,
    /// `sig`) is not remembered: anyone could make it up.
    pub(super) fn refuse(&mut self, r: &Record, e: Reason) {
        if matches!(e, Reason::Dup | Reason::Sig | Reason::Member) {
            return;
        }
        // Even a refusal that expires immediately proves this sequence
        // was used. Keep it for settle independently of refusal memory.
        if self.lost && r.author == self.db.own {
            self.db.next = self.db.next.max(r.seq.saturating_add(1));
        }
        let until = match e {
            Reason::Quota | Reason::Future => self.unix + self.period() / 1000,
            _ => r.expires,
        };
        let until = until.min(self.unix.saturating_add(TTL_MAX + CLOCK_SKEW));
        if until <= self.unix {
            return;
        }
        let m = &mut self.sync.refused;
        m.expire(self.unix);
        m.insert(r.hash, topic(&r.author, &r.path), until);
    }
    /// The ring member after `from` that is not down, has an address and
    /// was not tried at this sync time, the node excepted.
    fn ring_after(&self, from: Id) -> Option<Id> {
        let own = self.db.own;
        // A manifest change may have removed the previous partner.
        use std::ops::Bound::{Excluded, Unbounded};
        let after = self.db.members.range((Excluded(from), Unbounded));
        let wrap = self.db.members.range(..from);
        after
            .chain(wrap)
            .map(|(a, _)| *a)
            .take_while(|a| *a != own)
            .find(|a| self.reachable(*a) && !self.sync.tried.contains(a))
    }
    pub(super) fn is_down(&self, a: Id) -> bool {
        self.net.peers.get(&a).is_some_and(|p| p.down)
    }
    /// A sync partner: not down and with an address to open a series to.
    fn reachable(&self, a: Id) -> bool {
        !self.is_down(a) && self.addr(a).is_some()
    }
    /// Start a sync with `peer`; OPEN goes once the session is confirmed.
    fn begin(&mut self, peer: Id) {
        self.sync.tried.insert(peer);
        self.sync.run = Some(Run {
            peer,
            start: self.now,
            opened: false,
            manifest: None,
            reopened: false,
            open: Default::default(),
            todo: Default::default(),
            queries: 0,
            asked: Default::default(),
            cut: false,
            own: false,
            own_cut: false,
            records: Default::default(),
            waiting: Default::default(),
        });
        self.log("sync", json!({"peer":hex(&peer),"state":"start"}));
        if self.ready(peer) {
            self.sync_ready(peer)
        } else {
            self.connect(peer);
            // No series could be opened: the sync would only wait for T.
            if !(self.net.links.get(&peer)).is_some_and(|l| l.series.is_some()) {
                self.end(End::Failed)
            }
        }
    }
    /// The session with `peer` is confirmed: a sync waiting for it opens.
    pub(super) fn sync_ready(&mut self, peer: Id) {
        let Some(run) = self
            .sync
            .run
            .as_mut()
            .filter(|r| r.peer == peer && !r.opened)
        else {
            return;
        };
        run.opened = true;
        run.todo.push_back(Query::Open);
        self.pump()
    }
    /// Walk on after failure, and after incomplete attempts until the first success.
    fn end(&mut self, how: End) {
        let Some(run) = self.sync.run.take() else {
            return;
        };
        let state = match how {
            End::Complete => "complete",
            End::Incomplete => "incomplete",
            End::Failed => "failed",
        };
        self.log(
            "sync",
            json!({"peer":hex(&run.peer),"state":state,"queries":run.queries,"records":run.records.len()}),
        );
        match how {
            End::Complete => {
                if !self.sync.first {
                    self.sync.first = true;
                    let t = self.period();
                    self.sync.due = run.start + t / 2 + self.sync.draw() % t;
                }
                if self.lost {
                    self.settle()
                }
            }
            End::Incomplete if self.sync.first => {}
            End::Incomplete | End::Failed => {
                if let Some(next) = self.ring_after(run.peer) {
                    self.begin(next)
                }
            }
        }
    }
    /// The member `a` went down or changed its session: the syncs with it
    /// in both roles end, an opened one as failed.
    pub(super) fn sync_lost(&mut self, a: Id, down: bool) {
        self.sync.answers.remove(&a);
        if self
            .sync
            .run
            .as_ref()
            .is_some_and(|r| r.peer == a && (down || r.opened))
        {
            self.end(End::Failed)
        }
    }
    /// A manifest was installed: every sync ends as incomplete, except one
    /// waiting for this manifest, which opens again once; the refusal
    /// memory empties.
    pub(super) fn sync_manifest(&mut self) {
        self.sync.answers.clear();
        self.sync.refused.clear();
        self.sync.manifested.clear();
        let Some(run) = self.sync.run.as_mut() else {
            return;
        };
        if run.manifest.is_some() && !run.reopened && self.db.members.contains_key(&run.peer) {
            Self::reopen(run, self.now);
            self.pump()
        } else {
            self.end(End::Incomplete)
        }
    }
    fn reopen(run: &mut Run, now: u64) {
        run.reopened = true;
        run.manifest = None;
        run.open.clear();
        run.todo = [Query::Open].into();
        run.asked.clear();
        run.cut = false;
        run.own = false;
        run.own_cut = false;
        run.start = run.start.min(now);
    }
    pub(super) fn sync_acked(&mut self, a: Id) {
        self.sync_heard(a);
        // An ACK may make room for queries held back at SYNC_UNACKED.
        if (self.sync.run.as_ref()).is_some_and(|r| r.peer == a && r.opened) {
            self.pump()
        } else {
            self.sync_check(a)
        }
    }
    /// An acknowledgement or a fresh numbered datagram of `a`: the partner
    /// is working, the query timeouts start again.
    pub(super) fn sync_heard(&mut self, a: Id) {
        self.sync.heard.insert(a, self.now);
    }
    /// Answered WANTs whose records left the queue get their DONE; a sync
    /// whose queries are answered and whose records left the queue is
    /// complete.
    fn sync_check(&mut self, a: Id) {
        let Some(p) = self.net.peers.get_mut(&a) else {
            return;
        };
        if let Some(ans) = self.sync.answers.get_mut(&a) {
            let mut done = vec![];
            ans.dones.retain_mut(|(q, hs)| {
                gone(hs, p);
                if hs.is_empty() {
                    done.push(*q)
                }
                !hs.is_empty()
            });
            for q in done {
                p.sync(q, Op::Done);
            }
        }
        let signed = self.db.signed.hash;
        let Some(run) = self.sync.run.as_mut().filter(|r| r.peer == a && r.opened) else {
            return;
        };
        gone(&mut run.waiting, &self.net.peers[&a]);
        if !run.waiting.is_empty() {
            return;
        }
        if run.manifest.is_some() {
            // The own newer manifest reached the partner: open again, once.
            if run.records.contains(&signed) {
                if run.reopened {
                    return self.end(End::Failed);
                }
                Self::reopen(run, self.now);
                self.pump()
            }
        } else if run.open.is_empty() && run.todo.is_empty() {
            let how = if run.cut {
                End::Incomplete
            } else {
                End::Complete
            };
            self.end(how)
        }
    }
    /// Send queued queries up to SYNC_PARALLEL unanswered, at most
    /// SYNC_QUERIES per sync, while fewer than SYNC_UNACKED SYNC frames to
    /// the partner wait for an ACK.
    fn pump(&mut self) {
        let (serial, hash) = (self.db.signed.seq, self.db.signed.hash);
        let first = !self.sync.first;
        let Some(run) = self.sync.run.as_mut() else {
            return;
        };
        let peer = run.peer;
        let p = self.net.peers.entry(peer).or_default();
        let mut over = false;
        while run.open.len() < SYNC_PARALLEL
            && p.syncing() < SYNC_UNACKED
            && let Some(q) = run.todo.pop_front()
        {
            if run.queries >= SYNC_QUERIES {
                over = true;
                break;
            }
            run.queries += 1;
            let op = match &q {
                Query::Open => Op::Open(serial, hash, first),
                Query::Desc(v, after) => Op::Desc(v.clone(), after.clone()),
                Query::Want(v, whole) => Op::Want(v.clone(), *whole),
            };
            let n = p.sync(0, op);
            run.open.insert(n, (q, self.now));
        }
        if over {
            return self.end(End::Incomplete);
        }
        self.sync_check(peer)
    }
    /// Queue `r` to the partner of the running sync, once per sync.
    fn give(&mut self, r: Record) {
        let Some(run) = self.sync.run.as_mut() else {
            return;
        };
        if run.records.insert(r.hash) {
            run.waiting.push_back(r.hash);
            self.net
                .peers
                .entry(run.peer)
                .or_default()
                .enqueue(r, false)
        }
    }
    /// Queue every record of the own tree under `v`.
    fn give_under(&mut self, v: &Path) {
        let Some(x) = self.db.tree.get(v) else { return };
        let a: Id = v[0][..].try_into().unwrap();
        for (rel, ..) in x.records() {
            if let Some(r) = self.db.get(a, &join(v, &rel)).cloned() {
                self.give(r)
            }
        }
    }
    /// A version `(s, h)` of the topic at vertex `v` in a reply.
    fn version(&mut self, v: Path, s: u64, h: Id) {
        let a: Id = v[0][..].try_into().unwrap();
        let path = join(&v, "");
        let mine = self.db.get(a, &path);
        if mine.is_some_and(|r| r.hash == h) {
            return;
        }
        if mine.is_none_or(|r| newer(s, &h, r.seq, &r.hash)) {
            if !self.sync.refused.holds(&h, self.unix) {
                self.todo(Query::Want(v, false))
            }
        } else if let Some(r) =
            mine.filter(|r| self.db.tree.own(&a, &path) == Some((r.seq, r.hash)))
        {
            let r = r.clone();
            self.give(r)
        }
    }
    /// Queue query `q`, a DESC once per (vertex, after), and no more than
    /// SYNC_QUERIES per sync counting those sent: a partner that lists
    /// invented children grows no queue, and the sync ends incomplete.
    fn todo(&mut self, q: Query) {
        let Some(run) = self.sync.run.as_mut() else {
            return;
        };
        if let Query::Desc(v, after) = &q
            && run.asked.contains(&(v.clone(), after.clone()))
        {
            return;
        }
        if run.todo.len() + run.queries >= SYNC_QUERIES {
            run.cut = true;
            run.own_cut |= under(&q, &self.db.own);
            return;
        }
        if let Query::Desc(v, after) = &q {
            run.asked.insert((v.clone(), after.clone()));
        }
        run.todo.push_back(q)
    }
    /// A SYNC frame of `a` in its current session.
    pub(super) fn sync_msg(&mut self, a: Id, n: u32, q: u32, op: Op) -> Check<()> {
        if op.query() {
            self.answer(a, n, op)
        } else {
            self.reply(a, q, op)?;
            self.pump();
            Ok(())
        }
    }
    /// A query of `a` as responder.
    fn answer(&mut self, a: Id, n: u32, op: Op) -> Check<()> {
        let Some(to) = self.addr(a) else {
            return Ok(());
        };
        let size = self.size(to);
        let manifest = (self.db.signed.seq, self.db.signed.hash);
        if let Op::Open(serial, h, first) = op {
            let equal = (serial, h) == manifest;
            let half = self.period() / 2;
            let recent = (self.sync.opened.get(&a)).is_some_and(|t| self.now < t + half);
            // A member past its first sync would send this node the
            // records its own first sync is fetching from its partner.
            // Until the session with that partner is there, nobody is.
            let fetching = self.sync.run.as_ref().is_some_and(|r| r.opened);
            let joining = !first && !self.sync.first && fetching;
            let busy = equal && (recent || joining);
            self.sync.answers.remove(&a);
            if !busy {
                self.sync.answers.insert(a, Answer::default());
                if equal {
                    self.sync.opened.insert(a, self.now);
                }
            }
            let p = self.net.peers.entry(a).or_default();
            p.sync(n, Op::Root(manifest.0, manifest.1, busy));
            // The own newer manifest, for an OPEN without busy and at most
            // once per T/2 per member.
            let last = self.sync.manifested.get(&a);
            if !busy
                && newer(manifest.0, &manifest.1, serial, &h)
                && last.is_none_or(|t| self.now >= t + half)
            {
                self.sync.manifested.insert(a, self.now);
                p.enqueue(self.db.signed.clone(), false)
            }
            return Ok(());
        }
        let ans = self.sync.answers.get_mut(&a).ok_or(Reason::Sync)?;
        if ans.queries >= SYNC_QUERIES {
            return Err(Reason::Sync);
        }
        ans.queries += 1;
        let (v, after) = match op {
            Op::Desc(v, after) => {
                if !ans.descs.insert((v.clone(), after.clone())) {
                    return Err(Reason::Sync);
                }
                (v, after)
            }
            Op::Want(v, whole) => {
                let mut list = vec![];
                if let Some(x) = self.db.tree.get(&v) {
                    let author: Id = v[0][..].try_into().unwrap();
                    let rels = if whole {
                        x.records()
                    } else {
                        x.own
                            .map(|(s, h)| (String::new(), s, h))
                            .into_iter()
                            .collect()
                    };
                    for (rel, ..) in rels {
                        let t = (author, join(&v, &rel));
                        if ans.topics.insert(t.clone())
                            && let Some(r) = self.db.records.get(&t)
                        {
                            list.push(r.clone())
                        }
                    }
                }
                let p = self.net.peers.entry(a).or_default();
                let hashes = list.iter().map(|r| r.hash).collect();
                for r in list {
                    p.enqueue(r, false)
                }
                ans.dones.push((n, hashes));
                self.sync_check(a);
                return Ok(());
            }
            _ => unreachable!("a query"),
        };
        let reply = Self::describe(&self.db.tree, &v, &after, size);
        self.net
            .peers
            .entry(a)
            .or_default()
            .description(n, v, after, reply);
        Ok(())
    }
    /// The reply to DESC of `v` after `after` within `size` bytes.
    pub(super) fn describe(
        tree: &crate::tree::Tree,
        v: &Path,
        after: &[u8],
        size: usize,
    ) -> (Op, usize) {
        let x = tree.get(v);
        if !v.is_empty() && after.is_empty() {
            let Some(x) = x else {
                return (Op::Flat(vec![]), SYNC_HEADER);
            };
            if x.count <= FLAT_MAX {
                let list = x.records();
                let bytes: usize = list.iter().map(|(rel, ..)| rel.len() + 26).sum();
                if SYNC_HEADER + bytes <= size {
                    return (Op::Flat(list), SYNC_HEADER + bytes);
                }
            }
        }
        let Some(x) = x else {
            return (Op::Node(false, None, vec![]), SYNC_HEADER + 2);
        };
        let own = x.own.filter(|_| after.is_empty());
        let mut room = size - SYNC_HEADER - 2 - own.map_or(0, |_| 24);
        let lower = if after.is_empty() {
            std::ops::Bound::Unbounded
        } else {
            std::ops::Bound::Excluded(after.to_vec())
        };
        let mut children = vec![];
        let mut more = false;
        for (seg, c) in x.children.range((lower, std::ops::Bound::Unbounded)) {
            let cost = 1 + seg.len() + 16;
            if cost > room && !children.is_empty() {
                more = true;
                break;
            }
            room = room.saturating_sub(cost);
            children.push((seg.clone(), c.hash))
        }
        (Op::Node(more, own, children), size - room)
    }
    /// A reply of `a` to a query of the running sync.
    fn reply(&mut self, a: Id, q: u32, op: Op) -> Check<()> {
        let run = (self.sync.run.as_ref())
            .filter(|r| r.peer == a)
            .ok_or(Reason::Sync)?;
        let (query, _) = run.open.get(&q).ok_or(Reason::Sync)?.clone();
        let fits = match (&query, &op) {
            (Query::Open, Op::Root(..)) | (Query::Want(..), Op::Done) => true,
            (Query::Desc(v, after), Op::Node(_, own, children)) => {
                (own.is_none() || after.is_empty() && v.len() > 1)
                    && children.iter().all(|(s, _)| segment(v, s) && s > after)
            }
            (Query::Desc(v, after), Op::Flat(list)) => {
                after.is_empty()
                    && !v.is_empty()
                    && list.iter().all(|(rel, ..)| v.len() > 1 || !rel.is_empty())
            }
            _ => false,
        };
        if !fits {
            return Err(Reason::Sync);
        }
        self.sync.run.as_mut().unwrap().open.remove(&q);
        match (query, op) {
            (Query::Open, Op::Root(serial, h, busy)) => self.opened(serial, h, busy),
            (Query::Desc(v, after), Op::Node(more, own, children)) => {
                self.node(v, after, more, own, children)
            }
            (Query::Desc(v, _), Op::Flat(list)) => self.flat(v, list),
            _ => {}
        }
        self.own_compared();
        Ok(())
    }
    /// A node without its seq file goes on once its own author vertex is
    /// compared in full: every query under it answered, the records of a
    /// WANT acknowledged before its DONE. The rest of the sync may go on.
    fn own_compared(&mut self) {
        let own = self.db.own;
        let Some(run) = self.sync.run.as_ref().filter(|r| r.own && !r.own_cut) else {
            return;
        };
        if self.lost
            && !run.open.values().any(|(q, _)| under(q, &own))
            && !run.todo.iter().any(|q| under(q, &own))
        {
            self.settle()
        }
    }
    /// ROOT: equal manifests start the descent; otherwise the newer side
    /// sends its manifest and the sync waits.
    fn opened(&mut self, serial: u64, h: Id, busy: bool) {
        if busy {
            return self.end(End::Failed);
        }
        let (own, lost) = (self.db.own, self.lost);
        let mine = (self.db.signed.seq, self.db.signed.hash);
        if (serial, h) == mine {
            // A lost seq file: the own author vertex first.
            if lost {
                self.todo(Query::Desc(vec![own.to_vec()], vec![]));
                let run = self.sync.run.as_mut().unwrap();
                run.own = !run.own_cut;
            }
            self.todo(Query::Desc(vec![], vec![]));
            return;
        }
        self.sync.run.as_mut().unwrap().manifest = Some(self.now);
        if newer(mine.0, &mine.1, serial, &h) {
            let m = self.db.signed.clone();
            self.give(m)
        }
    }
    /// NODE: the vertex's own record, then the children in the range the
    /// part covers.
    fn node(
        &mut self,
        v: Path,
        after: Vec<u8>,
        more: bool,
        own: Option<(u64, Id)>,
        children: Vec<(Vec<u8>, Id)>,
    ) {
        let mine = self.db.tree.get(&v).cloned().unwrap_or_default();
        let child = |s: &[u8]| {
            let mut c = v.clone();
            c.push(s.to_vec());
            c
        };
        if after.is_empty() {
            match own {
                Some((s, h)) => self.version(v.clone(), s, h),
                None if mine.own.is_some() => {
                    let a: Id = v[0][..].try_into().unwrap();
                    if let Some(r) = self.db.get(a, &join(&v, "")).cloned() {
                        self.give(r)
                    }
                }
                None => {}
            }
        }
        let last = children.last().map(|c| c.0.clone());
        let theirs: BTreeMap<_, _> = children.into_iter().collect();
        for (s, h) in &theirs {
            match mine.children.get(s) {
                Some(c) if c.hash == *h => {}
                Some(_) => self.todo(Query::Desc(child(s), vec![])),
                None if self.sync.refused.under(&child(s), self.unix) => {
                    self.todo(Query::Desc(child(s), vec![]))
                }
                None => self.todo(Query::Want(child(s), true)),
            }
        }
        use std::ops::Bound::*;
        let upper = match (&last, more) {
            (Some(l), true) => Included(l.clone()),
            _ => Unbounded,
        };
        let lower = if after.is_empty() {
            Unbounded
        } else {
            Excluded(after)
        };
        for s in mine.children.range((lower, upper)).map(|(s, _)| s) {
            if !theirs.contains_key(s) {
                self.give_under(&child(s))
            }
        }
        if more {
            self.todo(Query::Desc(v, last.unwrap()))
        }
    }
    /// FLAT: every record under the vertex.
    fn flat(&mut self, v: Path, list: Vec<(String, u64, Id)>) {
        let a: Id = v[0][..].try_into().unwrap();
        let mut listed = BTreeSet::new();
        for (rel, s, h) in list {
            self.version(topic(&a, &join(&v, &rel)), s, h);
            listed.insert(rel);
        }
        let mine = self
            .db
            .tree
            .get(&v)
            .map(|x| x.records())
            .unwrap_or_default();
        for (rel, ..) in mine {
            if !listed.contains(&rel)
                && let Some(r) = self.db.get(a, &join(&v, &rel)).cloned()
            {
                self.give(r)
            }
        }
    }
    /// The sync timers: sync times, timeouts, handshakes with down
    /// members, the wait of a lost seq file.
    pub(super) fn sync_tick(&mut self) {
        let now = self.now;
        let t = self.period();
        let round = t.min(60_000);
        self.sync.refused.expire(self.unix);
        if self.lost {
            let alone = self.db.members.len() == 1
                || now >= self.start + t
                    && !(self.net.links.values())
                        .any(|l| l.session.as_ref().is_some_and(|s| s.confirmed));
            if alone {
                if self.db.members.len() > 1 {
                    self.log(
                        "seq",
                        json!({"level":"warn","reason":"no member reached, own sequences continue"}),
                    );
                }
                self.settle()
            }
        }
        if now >= self.sync.reconnect {
            self.sync.reconnect = now + round;
            for a in self.peers() {
                if self.is_down(a) {
                    self.connect(a)
                }
            }
        }
        if now >= self.sync.due {
            self.sync.tried.clear();
            let partner = if !self.sync.first {
                self.sync.due = now + round;
                self.greet();
                self.ring_after(self.db.own)
            } else {
                self.sync.due = (self.sync.due + t).max(now);
                self.sync.times += 1;
                if self.sync.times.is_multiple_of(SYNC_RANDOM) {
                    let up: Vec<Id> = (self.peers().into_iter())
                        .filter(|a| self.reachable(*a))
                        .collect();
                    (!up.is_empty()).then(|| up[(self.sync.draw() % up.len() as u64) as usize])
                } else {
                    self.ring_after(self.db.own)
                }
            };
            if let Some(p) = partner.filter(|_| self.sync.run.is_none()) {
                self.begin(p)
            }
        }
        let Some(run) = self.sync.run.as_ref() else {
            return;
        };
        let peer = run.peer;
        let last = self.sync.heard.get(&peer).copied().unwrap_or(0);
        let stalled = (run.open.values()).any(|(_, at)| now >= (*at).max(last) + SYNC_TIMEOUT)
            || run.manifest.is_some_and(|at| now >= at + SYNC_TIMEOUT);
        if stalled {
            self.end(End::Failed)
        } else if now >= run.start + if self.sync.first { t } else { t.max(SYNC_LONG) } {
            self.end(End::Incomplete)
        } else if !run.opened && self.ready(peer) {
            self.sync_ready(peer)
        } else {
            self.sync_check(peer)
        }
        for a in self.sync.answers.keys().copied().collect::<Vec<_>>() {
            self.sync_check(a)
        }
    }
    /// A node without its seq file goes on at the highest own sequence
    /// held or seen plus SEQ_GAP, above any the network may remember.
    pub(super) fn settle(&mut self) {
        if !self.lost {
            return;
        }
        let high = (self.db.next - 1).max(self.db.top());
        self.db.next = high.saturating_add(SEQ_GAP);
        self.db.bound = self.db.next;
        self.lost = false;
        // Own records held now came back by sync; catch-ups start above.
        self.push.start = self.push.start.max(high);
        self.log("seq", json!({"next":self.db.next}));
        let _ = self.reserve();
    }
}
#[cfg(test)]
#[path = "sync_tests.rs"]
mod tests;
