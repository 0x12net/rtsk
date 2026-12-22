//! Transport: pair keys, sessions and their handshakes, routes and route
//! sizes, and per-member delivery ([`Peer`]). It takes a datagram from the
//! wire up to an authenticated message of a member in its current session
//! and sends messages back along the member's route.
use super::Node;
use crate::{
    consts::*,
    db::Status,
    frag::Assemblies,
    id::*,
    pair::Keys,
    peer::Peer,
    record::*,
    session::{self, Link, Series, Session, Step},
    wire::*,
};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};
#[derive(Default)]
pub(super) struct Transport {
    pub(super) peers: BTreeMap<Id, Peer>,
    pub(super) assemblies: Assemblies,
    /// Static pair keys with the members of the installed manifest.
    pub(super) keys: Keys,
    /// Session, switch count and open series per member, in memory only.
    pub(super) links: BTreeMap<Id, Link>,
    /// Initiator nonces taken in this run.
    pub(super) nonces: u64,
    /// The first-contact nonce of the current round and the members whose
    /// RESP to it was taken.
    pub(super) first: Option<(Nonce, BTreeSet<Id>)>,
    /// The source of the RESP or CONF that made each member's current
    /// session, or of its later datagram that raised the highest counter.
    pub(super) learned: BTreeMap<Id, SocketAddr>,
    pub(super) routes: BTreeMap<Id, Vec<SocketAddr>>,
    /// Addresses that failed for one member, until the time given.
    pub(super) bad: BTreeMap<(Id, SocketAddr), u64>,
    /// The largest datagram for each route address, from the host's route
    /// MTU; none while the host has not answered.
    pub(super) sizes: BTreeMap<SocketAddr, Option<usize>>,
}
impl Transport {
    /// A removed member gets nothing more: its session, peer state,
    /// assemblies and failed addresses go. The switch count stays:
    /// responder nonces of this run never repeat for the member, also if it
    /// is readmitted, so its CONFs captured before stay `replay`.
    pub(super) fn remove(&mut self, a: Id) {
        self.peers.remove(&a);
        if let Some(l) = self.links.get_mut(&a) {
            *l = Link {
                switched: l.switched,
                ..Default::default()
            }
        }
        self.assemblies.clear(a);
        self.bad.retain(|(b, _), _| *b != a);
    }
}
impl Node {
    pub fn assembly_bytes(&self) -> usize {
        self.net.assemblies.bytes()
    }
    pub fn queue_len(&self) -> usize {
        self.net.peers.values().map(Peer::pending).sum()
    }
    pub(super) fn rekey(&mut self) {
        let members = self.db.members.iter().map(|(a, m)| (*a, m.key.as_str()));
        self.net.keys.rebuild(&self.cfg.key, members)
    }
    pub(super) fn status_of(&self, a: Id) -> Option<Status> {
        // A status restored from an old snapshot skipped the limits (D-05).
        let v = self.db.get(a, "_node")?.value();
        if v.len() > NODE_MAX {
            return None;
        }
        serde_json::from_slice::<Status>(v)
            .ok()
            .filter(|s| s.addr.len() <= NODE_ADDRS)
    }
    /// Manifest entries and own endpoints with the members they belong to.
    pub(super) fn fixed(&self) -> BTreeMap<SocketAddr, Vec<Id>> {
        let mut fixed: BTreeMap<SocketAddr, Vec<Id>> = BTreeMap::new();
        for (&a, m) in &self.db.members {
            for x in &m.addr {
                fixed.entry(*x).or_default().push(a);
            }
        }
        for x in &self.cfg.addrs {
            fixed.entry(*x).or_default().push(self.db.own);
        }
        fixed
    }
    /// Candidate addresses of member `a`, in this order: the source of its
    /// last datagram that raised its counter, its status addresses, its
    /// manifest entries. A status cannot name another member's manifest
    /// entry or an own endpoint.
    fn route(
        &self,
        a: Id,
        status: Option<Status>,
        fixed: &BTreeMap<SocketAddr, Vec<Id>>,
    ) -> Vec<SocketAddr> {
        let mine = |x: &SocketAddr| fixed.get(x).is_none_or(|o| o.iter().all(|b| *b == a));
        let mut list: Vec<SocketAddr> = status
            .into_iter()
            .flat_map(|s| s.addr)
            .filter(mine)
            .collect();
        list.extend(self.db.members.get(&a).into_iter().flat_map(|m| &m.addr));
        if a == self.db.own {
            list.extend(&self.cfg.addrs)
        }
        list.splice(0..0, self.net.learned.get(&a).copied());
        let mut unique = BTreeSet::new();
        list.retain(|x| unique.insert(*x));
        list
    }
    /// Rebuild candidate addresses; sizes of addresses no route names any
    /// more go.
    pub(super) fn routes(&mut self) {
        let fixed = self.fixed();
        self.net.routes = (self.db.members.keys())
            .map(|&a| (a, self.route(a, self.status_of(a), &fixed)))
            .collect();
        let live: BTreeSet<_> = self.net.routes.values().flatten().collect();
        self.net.sizes.retain(|x, _| live.contains(x));
    }
    /// The RESP or CONF that made a session with `a`, or a datagram of it
    /// that raised the highest counter, came from `from`: the peer is
    /// there now.
    pub(super) fn learn(&mut self, a: Id, from: SocketAddr) {
        self.net.bad.remove(&(a, from));
        let old = self.net.learned.insert(a, from);
        if old != Some(from) {
            let list = self.route(a, self.status_of(a), &self.fixed());
            self.net.routes.insert(a, list);
            // A roaming member leaves no size behind for each source.
            if let Some(old) = old
                && !self.net.routes.values().flatten().any(|x| *x == old)
            {
                self.net.sizes.remove(&old);
            }
        }
    }
    pub(super) fn addr(&self, a: Id) -> Option<SocketAddr> {
        let list = self.net.routes.get(&a).filter(|l| !l.is_empty())?;
        list.iter()
            .find(|x| self.net.bad.get(&(a, **x)).is_none_or(|t| *t <= self.now))
            .copied()
            .or_else(|| list.get(self.jitter as usize % list.len()).copied())
    }
    /// The largest datagram to `to`: the MTU of the route there, MTU_MIN
    /// until the host gives it. The first use of an address asks the host,
    /// once.
    pub(super) fn size(&mut self, to: SocketAddr) -> usize {
        match self.net.sizes.get(&to) {
            Some(s) => s.unwrap_or(MTU_MIN),
            None => {
                self.net.sizes.insert(to, None);
                self.out.push(super::Command::Probe(to));
                MTU_MIN
            }
        }
    }
    /// The host found `mtu` for the route to `to`: probed on request, again
    /// every ADDR_CHECK, or after a send failed with EMSGSIZE. An address
    /// the node does not use is ignored.
    pub fn route_mtu(&mut self, now: super::Now, to: SocketAddr, mtu: usize) {
        self.at(now);
        if let Some(s) = self.net.sizes.get_mut(&to) {
            let mtu = mtu.clamp(MTU_MIN, MTU_MAX);
            if s.replace(mtu).is_none_or(|old| mtu < old) {
                // Poll active routes now to re-cut any oversized flight,
                // also one sent to an earlier address of the member.
                for a in self.peers() {
                    if self.addr(a) == Some(to) {
                        self.flush(a)
                    }
                }
            }
        }
    }
    /// The datagram `m` to `peer` in the current session, confirmed or
    /// not, with the next counter.
    pub(super) fn seal(&mut self, peer: Id, m: &Msg) -> Option<Vec<u8>> {
        let s = self.net.links.get_mut(&peer)?.session.as_mut()?;
        Some(s.seal(self.db.own, m))
    }
    fn out(&mut self, to: SocketAddr, b: Vec<u8>, msg_id: Option<u32>) {
        if self.cfg.debug {
            self.log("send", json!({"peer":to,"msg_id":msg_id,"type":b[1]}));
        }
        self.out.push(super::Command::SendUdp(to, b))
    }
    /// Send `m` to `peer` in a confirmed session. Without one it waits for
    /// the handshake, which this opens if none runs: the peer queue goes
    /// out once the session is confirmed.
    pub(super) fn send(&mut self, to: SocketAddr, peer: Id, m: Msg) {
        #[cfg(feature = "adversary")]
        if let Some(t) = self.taps.as_mut() {
            return t.held.push((to, peer, m));
        }
        self.transmit(to, peer, m)
    }
    pub(super) fn transmit(&mut self, to: SocketAddr, peer: Id, m: Msg) {
        let own = self.db.own;
        let Some(s) = self.net.links.get_mut(&peer).and_then(Link::ready) else {
            self.connect(peer);
            return;
        };
        let b = s.seal(own, &m);
        self.out(to, b, m.number())
    }
    /// Whether datagrams can go to `a`: a confirmed session.
    pub(super) fn ready(&self, a: Id) -> bool {
        self.net
            .links
            .get(&a)
            .is_some_and(|l| l.session.as_ref().is_some_and(|s| s.confirmed))
    }
    /// Open a series with `a` if none runs and it has an address: an INIT
    /// with a new initiator nonce. The current session stays until a switch.
    pub(super) fn connect(&mut self, a: Id) {
        if self.net.keys.send(&a).is_none()
            || self.net.links.get(&a).is_some_and(|l| l.series.is_some())
        {
            return;
        }
        let Some(to) = self.addr(a) else { return };
        let nonce = self.nonce();
        self.net.links.entry(a).or_default().series = Some(Series::new(nonce, self.now));
        self.init(to, nonce)
    }
    fn nonce(&mut self) -> Nonce {
        self.net.nonces += 1;
        session::initiator_nonce(&self.cfg.seed, self.net.nonces - 1)
    }
    fn init(&mut self, to: SocketAddr, nonce: Nonce) {
        let b = Msg::Init(nonce).encode(self.db.own, [0; 4], 0, &[0; 32]);
        self.out(to, b, None)
    }
    /// Retry or end the open series with `a`.
    pub(super) fn retry(&mut self, a: Id) {
        let now = self.now;
        let Some(series) = self.net.links.get_mut(&a).and_then(|l| l.series.as_mut()) else {
            return;
        };
        let (nonce, resp) = (series.nonce, series.resp);
        match series.poll(now) {
            Step::Wait => {}
            Step::Retry => {
                let Some(to) = self.addr(a) else { return };
                match resp {
                    None => self.init(to, nonce),
                    Some(r) => {
                        if let Some(b) = self.seal(a, &Msg::Conf(nonce, r)) {
                            self.out(to, b, None)
                        }
                    }
                }
            }
            Step::Fail => {
                // The series ends, with its session if still unconfirmed.
                let link = self.net.links.get_mut(&a).unwrap();
                link.series = None;
                if link.session.as_ref().is_some_and(|s| !s.confirmed) {
                    link.session = None
                }
                let p = self.net.peers.entry(a).or_default();
                if !p.down {
                    p.lose();
                    self.down(a, self.addr(a))
                }
            }
        }
    }
    /// The member `a` went down at `to`: the syncs with it fail and its
    /// down catch-up starts.
    fn down(&mut self, a: Id, to: Option<SocketAddr>) {
        if let Some(to) = to {
            self.net.bad.insert((a, to), self.now + ADDR_RETRY);
        }
        self.sync_lost(a, true);
        self.push_down(a);
        self.log("down", json!({"peer":hex(&a)}))
    }
    pub(super) fn peers(&self) -> Vec<Id> {
        self.db
            .members
            .keys()
            .filter(|a| **a != self.db.own)
            .copied()
            .collect()
    }
    pub(super) fn flush(&mut self, a: Id) {
        let Some(to) = self.addr(a) else { return };
        let mtu = self.size(to);
        let ready = self.ready(a);
        let Some(p) = self.net.peers.get_mut(&a) else {
            return;
        };
        if p.down {
            return;
        }
        if !ready {
            if p.pending() > 0 {
                self.connect(a)
            }
            return;
        }
        let ack = p.ack(self.now, self.input_free.min(INPUT_QUEUE) as u16, false);
        let list = if self.net.sizes.get(&to).is_some_and(|s| s.is_some()) {
            let mut list = p.rebuild(self.now, mtu, |v, after| {
                Self::describe(&self.db.tree, v, after, mtu)
            });
            list.extend(p.poll(self.now, mtu));
            list
        } else {
            p.poll_unprobed(self.now)
        };
        if p.down {
            self.down(a, Some(to));
            self.connect(a)
        }
        if let Some(m) = ack {
            self.send(to, a, m)
        }
        for (m, retry) in list {
            if retry {
                self.count("retx");
                self.log("retx", json!({"peer":hex(&a),"msg_id":m.number()}))
            }
            self.send(to, a, m)
        }
    }
    /// First contact, while the node has no confirmed session with any
    /// member: an INIT with a new first-contact nonce, without retries, to
    /// each bootstrap address that is no member's manifest entry (such an
    /// address gets its member's series). Any member there may answer.
    pub(super) fn greet(&mut self) {
        self.net.first = None;
        if (self.net.links.values()).any(|l| l.session.as_ref().is_some_and(|s| s.confirmed)) {
            return;
        }
        let fixed = self.fixed();
        let to: Vec<_> = (self.cfg.bootstrap.iter())
            .filter(|x| !fixed.contains_key(x))
            .copied()
            .collect();
        if to.is_empty() {
            return;
        }
        let nonce = self.nonce();
        self.net.first = Some((nonce, BTreeSet::new()));
        for x in to {
            self.init(x, nonce)
        }
    }
    pub(super) fn handle(&mut self, from: SocketAddr, b: &[u8]) -> Check<()> {
        let h = Msg::head(b, MTU_MAX)?;
        let a = h.sender;
        // An unknown sender, a removed member or the node itself gets no
        // reply at all (D-15).
        if self.net.keys.recv(&a).is_none() {
            return Err(Reason::Member);
        }
        let current = (self.net.links.get(&a))
            .and_then(|l| l.session.as_ref())
            .map(|s| s.tag);
        match h.kind {
            INIT => return self.respond(from, a, Msg::nonces(b).0),
            RESP => return self.take(from, &h, b),
            CONF if current != Some(h.tag) => return self.conf(from, &h, b),
            _ if current != Some(h.tag) => return Err(Reason::Session),
            _ => {}
        }
        let s = (self.net.links.get_mut(&a))
            .and_then(|l| l.session.as_mut())
            .unwrap();
        let m = Msg::open(b, &h, Some(&s.recv))?;
        // The MAC holds: only a replay remains to refuse. Any other source
        // address is the peer roaming.
        let raised = s.window.accept(h.counter)?;
        let confirmed = std::mem::replace(&mut s.confirmed, true);
        if raised {
            self.learn(a, from)
        }
        if !confirmed {
            self.confirmed(a)
        }
        self.message(a, m)
    }
    /// Answer an INIT of member `a` from `from`, whatever the own state:
    /// RESP with the responder nonce for the current switch count, under
    /// the static key. Nothing is kept or changed, and the RESP is no
    /// larger than the INIT.
    fn respond(&mut self, from: SocketAddr, a: Id, init: Nonce) -> Check<()> {
        let c = self.net.links.get(&a).map_or(0, |l| l.switched);
        let resp = session::responder_nonce(&self.cfg.seed, &a, &init, c);
        let key = self.net.keys.send(&a).ok_or(Reason::Member)?;
        let b = Msg::Resp(init, resp).encode(self.db.own, [0; 4], 0, key);
        self.out(from, b, None);
        Ok(())
    }
    /// A RESP is taken only for the nonce of the open series in its INIT
    /// phase, or for the first-contact nonce once per member without a
    /// confirmed session: the node is the initiator of the new session,
    /// makes it current and sends CONF in it.
    fn take(&mut self, from: SocketAddr, h: &Head, b: &[u8]) -> Check<()> {
        let a = h.sender;
        let (init, resp) = Msg::nonces(b);
        let link = self.net.links.get(&a);
        let series = link.and_then(|l| l.series.as_ref());
        let own = series.is_some_and(|s| s.resp.is_none() && s.nonce == init);
        let first = !own
            && (self.net.first.as_ref())
                .is_some_and(|(n, taken)| *n == init && !taken.contains(&a))
            && !link.is_some_and(|l| l.session.as_ref().is_some_and(|s| s.confirmed))
            && !series.is_some_and(|s| s.resp.is_some());
        if !own && !first {
            return Err(Reason::Replay);
        }
        Msg::open(b, h, self.net.keys.recv(&a))?;
        let keys = (self.net.keys.session(&a, &init, &resp)).ok_or(Reason::Member)?;
        if let Some((_, taken)) = self.net.first.as_mut().filter(|_| first) {
            taken.insert(a);
        }
        self.switch(a, &init, &resp, keys, true, from);
        let now = self.now;
        let link = self.net.links.get_mut(&a).unwrap();
        let mut series = link.series.take().unwrap_or_else(|| Series::new(init, now));
        series.nonce = init;
        series.confirm(resp, now);
        link.series = Some(series);
        if let Some(b) = self.seal(a, &Msg::Conf(init, resp)) {
            self.out(from, b, None)
        }
        Ok(())
    }
    /// A CONF that names no current session asks to switch: its responder
    /// nonce must be the one this node gives for the initiator's nonce with
    /// its current switch count, so a CONF of an earlier switch or run is
    /// `replay`. While both sides run their own CONF phase the lower ID
    /// switches.
    fn conf(&mut self, from: SocketAddr, h: &Head, b: &[u8]) -> Check<()> {
        let a = h.sender;
        let (init, resp) = Msg::nonces(b);
        let c = self.net.links.get(&a).map_or(0, |l| l.switched);
        if resp != session::responder_nonce(&self.cfg.seed, &a, &init, c) {
            return Err(Reason::Replay);
        }
        let keys = (self.net.keys.session(&a, &resp, &init)).ok_or(Reason::Member)?;
        if session::tag(&init, &resp) != h.tag {
            return Err(Reason::Mac);
        }
        let m = Msg::open(b, h, Some(&keys.1))?;
        let link = self.net.links.get(&a);
        if (link.and_then(|l| l.series.as_ref())).is_some_and(|s| s.resp.is_some())
            && self.db.own > a
        {
            return Err(Reason::Session);
        }
        self.switch(a, &init, &resp, keys, false, from);
        let s = (self.net.links.get_mut(&a))
            .and_then(|l| l.session.as_mut())
            .unwrap();
        s.window.accept(h.counter)?;
        self.message(a, m)
    }
    /// Make the session of `init` and `resp` with `a` current: as
    /// initiator unconfirmed, as responder confirmed, with the own series
    /// ended and the switch count raised. The delivery and sync state of
    /// the previous session goes; pushes not acknowledged are queued again,
    /// after a down state with the down catch-up.
    fn switch(
        &mut self,
        a: Id,
        init: &Nonce,
        resp: &Nonce,
        keys: (crate::pair::Key, crate::pair::Key),
        initiator: bool,
        from: SocketAddr,
    ) {
        let link = self.net.links.entry(a).or_default();
        link.session = Some(Session::new(init, resp, keys, !initiator));
        if !initiator {
            link.switched += 1;
            link.series = None;
        }
        let p = self.net.peers.entry(a).or_default();
        let up = p.down;
        if up {
            self.log("up", json!({"peer":hex(&a)}));
        }
        let p = self.net.peers.entry(a).or_default();
        p.renew();
        p.prune(&self.db);
        if up {
            self.push_up(a)
        }
        self.net.assemblies.clear(a);
        self.sync_lost(a, false);
        self.learn(a, from);
        self.log(
            "session",
            json!({"peer":hex(&a),"initiator":initiator,"from":from}),
        );
    }
    /// The initiator's session with `a` is confirmed: the series ends, the
    /// switch count rises and what waited for it goes out, a sync waiting
    /// for it included. A
    /// late CONF of a crossing handshake the member started then names a
    /// responder nonce of an earlier count: it cannot switch this node to
    /// a session the member has already left.
    fn confirmed(&mut self, a: Id) {
        if let Some(l) = self.net.links.get_mut(&a) {
            l.series = None;
            l.switched += 1;
        }
        self.sync_ready(a)
    }
    /// An ACK to `a` at once, with the ranges due if any.
    pub(super) fn ack_now(&mut self, a: Id) {
        let credit = self.input_free.min(INPUT_QUEUE) as u16;
        let Some(to) = self.addr(a) else { return };
        if let Some(m) = (self.net.peers.entry(a).or_default()).ack(self.now, credit, true) {
            self.send(to, a, m)
        }
    }
}
