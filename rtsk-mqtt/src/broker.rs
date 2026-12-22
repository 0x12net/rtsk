pub fn hex(v: &[u8]) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect()
}
use crate::codec::*;
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    sync::Arc,
};
pub type Id = [u8; 16];
pub type Names = Map<String, Id>;
type Key = (Arc<str>, Arc<str>);
type Topic = (Id, String);
/// Whether a stored topic (author, path) may reach applications at all,
/// asked on every delivery. The node answers from the current manifest:
/// a request `_to/<target>/<path>` only while the `accept_to` of the
/// target allows its author for that path (P4).
pub type Gate = Box<dyn Fn(Id, &str) -> bool + Send>;
#[derive(Clone, Default)]
pub struct Rights {
    pub publish: Option<Vec<String>>,
    pub subscribe: Option<Vec<String>>,
}
pub fn valid(s: &str) -> bool {
    let Some((a, path)) = s.split_once('/') else {
        return s == "#";
    };
    if !(matches!(a, "+" | "{self}") || level(a))
        || a.len() == 32
            && a.bytes().all(|x| x.is_ascii_hexdigit())
            && a.bytes().any(|x| x.is_ascii_uppercase())
    {
        return false;
    }
    let p = path.strip_suffix("/#").unwrap_or(path);
    let ext = p.starts_with("_to/");
    p.len() <= if ext { 292 } else { 255 }
        && p.split('/').count() <= if ext { 18 } else { 16 }
        && (path == "#"
            || (p.split('/').enumerate())
                // `{self}` also names the target of requests in rights.
                .all(|(i, x)| x == "+" || level(x) || ext && i == 1 && x == "{self}"))
}
fn level(x: &str) -> bool {
    !x.is_empty()
        && x.len() <= 64
        && x.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
fn resolve(a: &str, names: &Names) -> Option<Id> {
    if a.len() == 32
        && a.bytes()
            .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
    {
        let mut id = [0; 16];
        for (i, b) in id.iter_mut().enumerate() {
            *b = u8::from_str_radix(&a[i * 2..i * 2 + 2], 16).ok()?
        }
        Some(id)
    } else {
        names.get(a).copied()
    }
}
fn parts(s: &str) -> (&str, &str) {
    s.split_once('/').unwrap_or(("+", "#"))
}
fn matches(s: &str, t: &Topic, names: &Names) -> bool {
    let (a, p) = parts(s);
    if a != "+" && resolve(a, names) != Some(t.0) || t.1.starts_with('_') && !p.starts_with('_') {
        return false;
    }
    let mut l = t.1.split('/');
    for seg in p.split('/') {
        if seg == "#" {
            return true;
        }
        let Some(v) = l.next() else { return false };
        if seg != "+" && seg != v {
            return false;
        }
    }
    l.next().is_none()
}
fn intersection(a: &str, b: &str, names: &Names) -> Option<String> {
    let (x, p) = parts(a);
    let (y, q) = parts(b);
    if x != "+"
        && y != "+"
        && x != y
        && (resolve(x, names).is_none() || resolve(x, names) != resolve(y, names))
        || p.starts_with('_') != q.starts_with('_')
    {
        return None;
    }
    if a == "#" || b == "#" {
        return Some(if a == "#" { b } else { a }.to_owned());
    }
    let mut levels = vec![if x == "+" { y } else { x }];
    let (mut l, mut r) = (p.split('/'), q.split('/'));
    loop {
        match (l.next(), r.next()) {
            (Some("#"), tail) => {
                levels.extend(tail.into_iter().chain(r));
                break;
            }
            (tail, Some("#")) => {
                levels.extend(tail.into_iter().chain(l));
                break;
            }
            (Some("+"), Some(v)) | (Some(v), Some("+")) => levels.push(v),
            (Some(a), Some(b)) if a == b => levels.push(a),
            (None, None) => break,
            _ => return None,
        }
    }
    let filter = levels.join("/");
    // The combined literals can exceed the path length limit.
    valid(&filter).then_some(filter)
}
fn allowed(acl: &Option<Vec<String>>, t: &Topic, n: &Names) -> bool {
    acl.as_ref()
        .is_none_or(|list| list.iter().any(|f| matches(f, t, n)))
}
/// The host's clocks at an event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Now {
    /// Milliseconds of a monotonic clock (CLOCK_BOOTTIME in the node): the
    /// will delay and the session expiry, so a step of the system clock
    /// moves neither.
    pub mono: u64,
    /// Unix seconds of the system clock: record lifetimes (`expires`) and
    /// the Message Expiry Interval derived from them, nothing else.
    pub unix: u64,
}
struct Will {
    /// Monotonic milliseconds.
    due: u64,
    topic: Topic,
    record: Record,
}
#[derive(Clone, Copy)]
struct Delivery {
    replay: bool,
    local: bool,
}
#[derive(Default)]
struct Session {
    online: u64,
    /// Monotonic milliseconds.
    until: u64,
    rights: Rights,
    subs: Map<String, (u8, Option<u32>)>,
    dirty: Map<Topic, Delivery>,
    pending: Vec<Pending>,
    will: Option<Will>,
    q2: Set<u16>,
}
#[derive(Default)]
pub struct Connection {
    pub token: u64,
    key: Key,
    pub expiry: u32,
    pub receive: usize,
    pub max: usize,
    aliases: Map<u16, String>,
    out: Map<Topic, u16>,
    alias_max: usize,
    next: u16,
    omit_problems: bool,
}
impl Connection {
    pub fn resolve(&mut self, p: &mut Publish) -> Result<(), u8> {
        if let Some(a) = p.props.alias {
            if a > 32 {
                return Err(0x94);
            }
            if p.topic.is_empty() {
                p.topic = self.aliases.get(&a).ok_or(0x94)?.clone()
            } else {
                self.aliases.insert(a, p.topic.clone());
            }
        }
        Ok(())
    }
}
type Payload = Arc<dyn AsRef<[u8]> + Send + Sync>;

/// The transport writes the header and shared payload as one MQTT packet.
pub struct Outbound {
    pub header: Vec<u8>,
    pub payload: Payload,
}

// Only sent QoS 1 publications need snapshots. Keep connection-specific aliases
// and remaining lifetimes out of them so a resumed connection can rebuild both.
struct Pending {
    topic: Topic,
    id: u16,
    retain: bool,
    props: Vec<u8>,
    value: Payload,
    expires: u64,
    sent: bool,
}
impl Pending {
    fn size(&self) -> usize {
        self.props.len() + self.value.as_ref().as_ref().len()
    }
    fn encode(&self, c: &mut Connection, now: u64, dup: bool) -> Option<Outbound> {
        let mut props = self.props.clone();
        if self.expires != 0 {
            props.push(2);
            props.extend(((self.expires - now).min(u32::MAX as u64) as u32).to_be_bytes())
        }
        let alias = c.out.get(&self.topic).copied();
        let new = alias.is_none() && c.out.len() < c.alias_max;
        if new || alias.is_some() {
            props.push(35);
            props.extend(alias.unwrap_or(c.out.len() as u16 + 1).to_be_bytes())
        }
        let mut b = vec![];
        if alias.is_some() {
            field(&mut b, &[])
        } else {
            field(
                &mut b,
                format!("{}/{}", hex(&self.topic.0), self.topic.1).as_bytes(),
            )
        }
        if self.id != 0 {
            b.extend(self.id.to_be_bytes())
        }
        var(&mut b, props.len());
        b.extend(props);
        let len = self.value.as_ref().as_ref().len();
        let mut header =
            vec![48 | (dup as u8) << 3 | ((self.id != 0) as u8) << 1 | self.retain as u8];
        var(&mut header, b.len() + len);
        if header.len() + b.len() + len > c.max {
            return None;
        }
        header.extend(b);
        if new {
            c.out.insert(self.topic.clone(), c.out.len() as u16 + 1);
        }
        Some(Outbound {
            header,
            payload: self.value.clone(),
        })
    }
}

pub struct Record {
    pub value: Payload,
    pub props: Vec<u8>,
    pub retain: bool,
    pub expires: u64,
    pub origin: u64,
}
pub struct Broker {
    names: Names,
    own: Id,
    db: Map<Topic, Record>,
    // Local wills are never signed, forwarded or included in snapshots.
    local: Map<Topic, Record>,
    sessions: Map<Key, Session>,
    index: Map<String, Set<(Key, String)>>,
    limit: usize,
    gate: Gate,
    /// The union of the sessions' filters may have changed since
    /// [`Broker::changed_filters`] last reported it.
    refilter: bool,
}
impl Broker {
    pub fn new(own: Id, limit: usize) -> Self {
        Self {
            own,
            names: Map::new(),
            db: Map::new(),
            local: Map::new(),
            sessions: Map::new(),
            index: Map::new(),
            limit,
            refilter: true,
            // Until the node sets the manifest's gate no request is delivered.
            gate: Box::new(|_, p| !p.starts_with("_to/")),
        }
    }
    /// Replace the delivery gate; it applies to everything not yet sent,
    /// including retained replay and resumed QoS 1 retries. A stored
    /// request the old gate refused and the new one allows is offered to
    /// matching subscriptions now: it may have arrived before the manifest
    /// that grants it.
    pub fn gate(&mut self, gate: Gate) {
        let old = std::mem::replace(&mut self.gate, gate);
        for t in self.db.keys() {
            if !t.1.starts_with("_to/") || old(t.0, &t.1) || !(self.gate)(t.0, &t.1) {
                continue;
            }
            for s in self.sessions.values_mut() {
                if s.subs.keys().any(|f| matches(f, t, &self.names))
                    && allowed(&s.rights.subscribe, t, &self.names)
                {
                    s.dirty.insert(
                        t.clone(),
                        Delivery {
                            replay: false,
                            local: false,
                        },
                    );
                }
            }
        }
    }
    /// Replace the manifest's names: name filters resolve to other IDs.
    pub fn set_names(&mut self, names: Names) {
        self.names = names;
        self.refilter = true;
    }
    /// The union of filters allowed by each session's subscribe rights,
    /// including disconnected sessions until expiry. For `_sub`, the first
    /// level is a member ID in lowercase hex, `+` or a lone `#`. Omit
    /// filters with unresolved names. Stop once the union proves overflow:
    /// the core then announces its fallback and logs a warning.
    pub fn filters(&self) -> Set<String> {
        // Match rtsk-core's SUB_FILTERS. The core drops the implied
        // request filter before checking the limit.
        const SUB_FILTERS: usize = 128;
        let implied = format!("+/_to/{}/#", hex(&self.own));
        let mut union = Set::new();
        let mut overflow = |f: &str| {
            let filter = match f.split_once('/') {
                None | Some(("+", _)) => f.to_owned(),
                Some((a, p)) => {
                    let Some(id) = resolve(a, &self.names) else {
                        return false;
                    };
                    format!("{}/{p}", hex(&id))
                }
            };
            union.insert(filter);
            union.len() > SUB_FILTERS + usize::from(union.contains(&implied))
        };
        for s in self.sessions.values() {
            for f in s.subs.keys() {
                if let Some(acl) = &s.rights.subscribe {
                    for rule in acl {
                        if let Some(narrow) = intersection(f, rule, &self.names)
                            && overflow(&narrow)
                        {
                            return union;
                        }
                    }
                } else if overflow(f) {
                    return union;
                }
            }
        }
        union
    }
    /// The union of [`Broker::filters`] when a subscription, an
    /// unsubscription, changed rights, session end or expiry or new names may
    /// have changed it since the last call; the first call reports it.
    pub fn changed_filters(&mut self) -> Option<Set<String>> {
        std::mem::take(&mut self.refilter).then(|| self.filters())
    }
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }
    pub fn clients(&self) -> usize {
        self.sessions.values().filter(|s| s.online != 0).count()
    }
    pub fn prune(&mut self, keep: impl Fn(Id, &str) -> bool) {
        self.db.retain(|(id, p), _| keep(*id, p));
        let active = self.names.values().any(|id| *id == self.own);
        if !active {
            self.local.clear();
            for s in self.sessions.values_mut() {
                s.will = None
            }
        }
        for s in self.sessions.values_mut() {
            s.pending.retain(|p| {
                active
                    && (self.names.values().any(|id| *id == p.topic.0)
                        || p.topic.1 == "_manifest" && self.db.contains_key(&p.topic))
            });
            s.dirty.retain(|k, d| {
                if d.local {
                    self.local.contains_key(k)
                } else {
                    self.db.contains_key(k)
                }
            })
        }
    }
    pub fn stored(&mut self, t: Topic, r: Record) {
        self.local.remove(&t);
        self.changed(&t, &r, false);
        self.db.insert(t, r);
    }
    fn changed(&mut self, t: &Topic, r: &Record, local: bool) {
        let seg = t.1.split('/').next().unwrap();
        for k in [seg, "+", "#"] {
            if let Some(list) = self.index.get(k) {
                for (key, f) in list {
                    let s = self.sessions.get_mut(key).unwrap();
                    if (r.origin == 0 || s.online != r.origin || s.subs[f].0 & 4 == 0)
                        && matches(f, t, &self.names)
                        && allowed(&s.rights.subscribe, t, &self.names)
                    {
                        s.dirty.insert(
                            t.clone(),
                            Delivery {
                                replay: false,
                                local,
                            },
                        );
                    }
                }
            }
        }
    }
    fn indexed(&mut self, key: &Key, f: &str, add: bool) {
        let seg = parts(f).1.split('/').next().unwrap();
        let entry = (key.clone(), f.to_owned());
        if add {
            self.index.entry(seg.into()).or_default().insert(entry);
        } else if let Some(list) = self.index.get_mut(seg) {
            list.remove(&entry);
            if list.is_empty() {
                self.index.remove(seg);
            }
        }
    }
    fn remove(&mut self, key: &Key) {
        if let Some(s) = self.sessions.remove(key) {
            self.refilter |= !s.subs.is_empty();
            for f in s.subs.keys() {
                self.indexed(key, f, false)
            }
        }
    }
    pub fn open(
        &mut self,
        c: &Connect,
        rights: Rights,
        token: u64,
        now: Now,
    ) -> (Connection, bool) {
        let key: Key = (c.user.as_str().into(), c.id.as_str().into());
        self.tick(now);
        if c.clean
            && let Some(w) = self.sessions.get_mut(&key).and_then(|s| s.will.take())
        {
            self.emit(w, now.unix)
        }
        let expired: Vec<_> = self
            .sessions
            .iter()
            .filter(|(k, s)| (s.online == 0 && s.until <= now.mono) || c.clean && **k == key)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.remove(&k)
        }
        let present = self.sessions.contains_key(&key);
        let s = self.sessions.entry(key.clone()).or_default();
        s.will = None;
        for p in &mut s.pending {
            p.sent = false;
        }
        s.online = token;
        self.refilter |= !s.subs.is_empty() && s.rights.subscribe != rights.subscribe;
        s.rights = rights;
        (
            Connection {
                token,
                key,
                omit_problems: c.props.omit_problems,
                expiry: c.props.expiry.unwrap_or(0),
                receive: c.props.receive.unwrap_or(256).min(256) as usize,
                max: c.props.max.unwrap_or(u32::MAX) as usize,
                alias_max: c.props.aliases.min(256) as usize,
                ..Default::default()
            },
            present,
        )
    }
    pub fn active(&self, c: &Connection) -> bool {
        self.sessions
            .get(&c.key)
            .is_some_and(|s| s.online == c.token)
    }
    /// Arm a node-local Will on unexpected loss. Expiry starts at publication.
    pub fn will(&mut self, c: &Connection, p: Publish, ttl: u64, now: Now) -> Result<(), u8> {
        let topic = self.route(c, &p)?;
        if topic.0 != self.own {
            return Err(0x87);
        }
        let delay = p.props.delay.min(c.expiry);
        let w = Will {
            due: now.mono.saturating_add(u64::from(delay) * 1000),
            topic,
            record: Record {
                retain: p.flags & 1 != 0 && !p.value.is_empty(),
                value: Arc::new(p.value),
                props: p.props.tlv,
                origin: c.token,
                expires: ttl,
            },
        };
        if delay == 0 {
            self.emit(w, now.unix)
        } else {
            self.sessions.get_mut(&c.key).unwrap().will = Some(w)
        }
        Ok(())
    }
    /// `unix` starts the will's lifetime: it is a record lifetime.
    fn emit(&mut self, mut w: Will, unix: u64) {
        if !self.names.values().any(|id| *id == self.own) {
            return;
        }
        w.record.expires = unix.saturating_add(w.record.expires);
        if self.local.len() >= 256
            && !self.local.contains_key(&w.topic)
            && let Some(k) = self
                .local
                .iter()
                .min_by_key(|(_, r)| r.expires)
                .map(|(k, _)| k.clone())
        {
            self.local.remove(&k);
        }
        self.changed(&w.topic, &w.record, true);
        self.local.insert(w.topic, w.record);
    }
    pub fn tick(&mut self, now: Now) -> bool {
        self.local.retain(|_, v| v.expires > now.unix);
        let mut due = vec![];
        for s in self.sessions.values_mut() {
            if let Some(w) = s.will.take_if(|w| w.due <= now.mono) {
                due.push(w)
            }
        }
        let wake = !due.is_empty();
        for w in due {
            self.emit(w, now.unix)
        }
        let expired: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.online == 0 && s.until <= now.mono)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.remove(&k)
        }
        wake
    }
    pub fn close(&mut self, c: &Connection, now: Now) {
        if !self.active(c) {
            return;
        }
        if c.expiry == 0 {
            self.remove(&c.key);
            return;
        }
        let s = self.sessions.get_mut(&c.key).unwrap();
        s.online = 0;
        s.until = now.mono.saturating_add(u64::from(c.expiry) * 1000);
        if self.sessions.len() > 256
            && let Some((k, _)) = self
                .sessions
                .iter()
                .filter(|(_, s)| s.online == 0)
                .min_by_key(|(_, s)| s.until)
        {
            let k = k.clone();
            if let Some(w) = self.sessions.get_mut(&k).and_then(|s| s.will.take()) {
                self.emit(w, now.unix)
            }
            self.remove(&k)
        }
    }
    pub fn route(&self, c: &Connection, p: &Publish) -> Result<Topic, u8> {
        if !self.active(c) || !self.names.values().any(|id| *id == self.own) {
            return Err(0x87);
        }
        if p.value.len() > 1048576 || p.props.tlv.len() > 1024 {
            return Err(0x95);
        }
        p.check_payload()?;
        let (a, path) = p.topic.split_once('/').ok_or(0x90)?;
        let target = resolve(a, &self.names).ok_or(0x90)?;
        if path.starts_with('_')
            || !valid(&p.topic)
            || path.contains(['+', '#'])
            || !self.names.values().any(|id| *id == target)
        {
            return Err(0x90);
        }
        let t = (target, path.to_string());
        if !allowed(&self.sessions[&c.key].rights.publish, &t, &self.names) {
            return Err(0x87);
        }
        Ok(t)
    }
    pub fn duplicate(&self, c: &Connection, p: &Publish) -> Option<u8> {
        if !self.active(c) {
            return Some(0x87);
        }
        if p.flags & 6 == 4 {
            let s = &self.sessions[&c.key];
            if s.q2.contains(&p.id) {
                Some(0)
            } else if s.q2.len() >= 256 {
                Some(0x93)
            } else {
                None
            }
        } else {
            None
        }
    }
    pub fn finish(&mut self, c: &mut Connection, p: &Publish, code: u8) -> Vec<u8> {
        let header = match p.flags & 6 {
            2 => 64,
            4 => {
                if code < 128 && self.active(c) {
                    self.sessions.get_mut(&c.key).unwrap().q2.insert(p.id);
                }
                80
            }
            _ => return vec![],
        };
        let reason = match code {
            0x87 => "Publication not authorized",
            0x90 => "Invalid topic or unknown target",
            0x95 => "Payload or properties too large",
            0x97 => "Quota exceeded",
            0x99 => "Payload is not UTF-8",
            _ => "",
        };
        // These short strings keep both MQTT length fields within one byte.
        if c.omit_problems || reason.is_empty() || 9 + reason.len() > c.max {
            return ack(header, p.id, &[code]);
        }
        let mut props = vec![code, (3 + reason.len()) as u8, 31];
        field(&mut props, reason.as_bytes());
        ack(header, p.id, &props)
    }
    fn subscribe(&mut self, c: &Connection, f: String, opt: u8, sub: Option<u32>) -> u8 {
        if f.starts_with("$share/") {
            return 0x9e;
        }
        if f.contains("{self}") || !valid(&f) {
            return 0x8f;
        }
        let total: usize = self.sessions.values().map(|s| s.subs.len()).sum();
        let s = self.sessions.get_mut(&c.key).unwrap();
        if s.rights.subscribe.as_ref().is_some_and(|acl| {
            !acl.iter()
                .any(|a| intersection(a, &f, &self.names).is_some())
        }) {
            return 0x87;
        }
        if !s.subs.contains_key(&f) && (total >= self.limit || s.subs.len() >= 1024) {
            return 0x97;
        }
        let new = s.subs.insert(f.clone(), (opt, sub)).is_none();
        self.refilter |= new;
        if opt >> 4 == 0 || opt >> 4 == 1 && new {
            let local = self.local.iter().filter(|(t, _)| !self.db.contains_key(*t));
            for (t, r) in self.db.iter().chain(local) {
                if r.retain
                    && matches(&f, t, &self.names)
                    && allowed(&s.rights.subscribe, t, &self.names)
                {
                    s.dirty.insert(
                        t.clone(),
                        Delivery {
                            replay: true,
                            local: !self.db.contains_key(t),
                        },
                    );
                }
            }
        }
        self.indexed(&c.key, &f, true);
        (opt & 3).min(1)
    }
    pub fn control(&mut self, c: &Connection, p: Packet) -> Result<Vec<u8>, u8> {
        if !self.active(c) {
            return Err(0x8e);
        }
        match p {
            Packet::Ping => Ok(vec![208, 0]),
            Packet::Subscribe(id, sub, list) => Ok(ack(
                144,
                id,
                &list
                    .into_iter()
                    .map(|(f, opt)| self.subscribe(c, f, opt, sub))
                    .collect::<Vec<_>>(),
            )),
            Packet::Unsubscribe(id, list) => Ok(ack(
                176,
                id,
                &list
                    .into_iter()
                    .map(|f| {
                        self.indexed(&c.key, &f, false);
                        if self
                            .sessions
                            .get_mut(&c.key)
                            .unwrap()
                            .subs
                            .remove(&f)
                            .is_some()
                        {
                            self.refilter = true;
                            0
                        } else {
                            17
                        }
                    })
                    .collect::<Vec<_>>(),
            )),
            Packet::Ack(h, id) => {
                let s = self.sessions.get_mut(&c.key).unwrap();
                match h {
                    64 => {
                        s.pending.retain(|p| p.id != id || !p.sent);
                        Ok(vec![])
                    }
                    98 => Ok(ack(112, id, &[if s.q2.remove(&id) { 0 } else { 146 }])),
                    _ => Err(0x82),
                }
            }
            _ => Err(0x82),
        }
    }
    /// `unix`: Unix seconds, against record lifetimes.
    pub fn next(&mut self, c: &mut Connection, unix: u64) -> Option<Vec<u8>> {
        let mut out = self.outbound(c, unix)?;
        out.header.extend_from_slice(out.payload.as_ref().as_ref());
        Some(out.header)
    }
    /// `now`: Unix seconds, against record lifetimes.
    pub fn outbound(&mut self, c: &mut Connection, now: u64) -> Option<Outbound> {
        if !self.active(c) {
            return None;
        }
        let s = self.sessions.get_mut(&c.key)?;
        // Sent packets form a prefix. A resumed connection may have a smaller window.
        let i = s.pending.partition_point(|p| p.sent);
        if i >= c.receive {
            return None;
        }
        while let Some(p) = s.pending.get_mut(i) {
            if (p.expires == 0 || p.expires > now)
                && allowed(&s.rights.subscribe, &p.topic, &self.names)
                && (self.gate)(p.topic.0, &p.topic.1)
                && let Some(out) = p.encode(c, now, true)
            {
                p.sent = true;
                return Some(out);
            }
            s.pending.remove(i);
        }
        loop {
            let (t, Delivery { replay, local }) = s.dirty.pop_first()?;
            let Some(r) = (if local {
                self.local.get(&t)
            } else {
                self.db.get(&t)
            }) else {
                continue;
            };
            if r.expires != 0 && r.expires <= now
                || replay && !r.retain
                || !allowed(&s.rights.subscribe, &t, &self.names)
                || !(self.gate)(t.0, &t.1)
            {
                continue;
            }
            let Ok(mut props) = outgoing(&r.props) else {
                continue;
            };
            let mut qos = None;
            let mut retain = replay;
            for (f, (opt, id)) in &s.subs {
                if matches(f, &t, &self.names) && (*opt & 4 == 0 || r.origin != c.token) {
                    qos = Some(qos.unwrap_or(0).max((*opt & 3).min(1)));
                    retain |= opt & 8 != 0 && r.retain;
                    if let Some(v) = id {
                        props.push(11);
                        var(&mut props, *v as usize)
                    }
                }
            }
            let Some(q) = qos else { continue };
            let id = if q > 0 {
                loop {
                    c.next = c.next.wrapping_add(1);
                    if c.next != 0 && !s.pending.iter().any(|p| p.id == c.next) {
                        break c.next;
                    }
                }
            } else {
                0
            };
            let p = Pending {
                topic: t,
                id,
                retain,
                props,
                value: r.value.clone(),
                expires: r.expires,
                sent: true,
            };
            // Bound older versions pinned by a slow subscriber to one packet budget.
            if q > 0
                && !s.pending.is_empty()
                && s.pending.iter().map(Pending::size).sum::<usize>() + p.size() > crate::MAX_PACKET
            {
                s.dirty.insert(p.topic, Delivery { replay, local });
                return None;
            }
            let Some(out) = p.encode(c, now, false) else {
                continue;
            };
            if q > 0 {
                s.pending.push(p);
            }
            return Some(out);
        }
    }
}
/// Both clocks at `s` seconds.
#[cfg(test)]
fn at(s: u64) -> Now {
    Now {
        mono: s * 1000,
        unix: s,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn connect(user: &str) -> Connect {
        Connect {
            clean: false,
            id: "client".into(),
            user: user.into(),
            password: None,
            keep: 10,
            props: Props {
                expiry: Some(20),
                receive: Some(1),
                ..Default::default()
            },
            will: None,
        }
    }
    fn fixture() -> (Broker, Connection) {
        let mut b = Broker::new([1; 16], 2);
        b.names.insert("self".into(), [1; 16]);
        b.names.insert("gw".into(), [2; 16]);
        let (c, _) = b.open(&connect("app"), Rights::default(), 1, at(10));
        (b, c)
    }
    fn record(origin: u64) -> Record {
        Record {
            retain: true,
            value: Arc::new(vec![4u8]),
            props: vec![],
            expires: 100,
            origin,
        }
    }
    fn publication(topic: &str) -> Publish {
        Publish {
            flags: 3,
            id: 1,
            topic: topic.into(),
            value: vec![],
            props: Default::default(),
        }
    }
    #[test]
    fn takeover_is_per_user() {
        let (mut b, c) = fixture();
        let (_, present) = b.open(&connect("other"), Rights::default(), 2, at(11));
        assert!(!present && b.active(&c));
        let (d, present) = b.open(&connect("app"), Rights::default(), 3, at(12));
        assert!(present && !b.active(&c));
        b.close(&c, at(15));
        assert!(b.active(&d));
        b.close(&d, at(16));
        assert!(!b.open(&connect("app"), Rights::default(), 4, at(36)).1)
    }
    #[test]
    fn sub_options() {
        let (mut b, mut c) = fixture();
        let t = ([2; 16], "valve".into());
        b.stored(t.clone(), record(0));
        assert_eq!(b.subscribe(&c, "gw/+".into(), 1 | 4 | 8 | 32, Some(10)), 1);
        assert!(b.next(&mut c, 10).is_none());
        b.stored(t.clone(), record(1));
        assert!(b.next(&mut c, 10).is_none());
        b.stored(t.clone(), record(2));
        let msg = b.next(&mut c, 10).unwrap();
        assert_eq!(msg[0], 51);
        assert!(msg.windows(2).any(|w| w == [11, 10]));
        assert!(msg.windows(32).any(|w| w == hex(&[2; 16]).as_bytes()));
        b.stored(t.clone(), record(2));
        assert!(b.next(&mut c, 10).is_none());
        b.control(&c, Packet::Ack(64, 1)).unwrap();
        assert!(b.next(&mut c, 10).is_some());
        b.names.insert("gw".into(), [3; 16]);
        b.control(&c, Packet::Ack(64, 2)).unwrap();
        b.stored(t, record(2));
        assert!(b.next(&mut c, 10).is_none());
        b.stored(([3; 16], "valve".into()), record(2));
        assert!(b.next(&mut c, 10).is_some())
    }
    #[test]
    fn self_names_the_request_target_in_rights_only() {
        assert!(valid("+/_to/{self}/cmd/#"));
        assert!(!valid("+/cmd/{self}") && !valid("+/_to/x/{self}"));
        let (mut b, c) = fixture();
        assert_eq!(b.subscribe(&c, "+/_to/{self}/cmd/#".into(), 0, None), 0x8f);
        let own = format!("+/_to/{}/cmd/#", hex(&[1; 16]));
        let rights = Some(vec![own.clone()]);
        b.sessions.get_mut(&c.key).unwrap().rights.subscribe = rights;
        assert_eq!(b.subscribe(&c, own, 0, None), 0);
    }
    #[test]
    fn retained_acl() {
        let (mut b, mut c) = fixture();
        b.sessions.get_mut(&c.key).unwrap().rights.subscribe = Some(vec!["gw/temp/#".into()]);
        b.stored(([2; 16], "temp".into()), record(2));
        b.stored(([2; 16], "other".into()), record(2));
        assert_eq!(b.subscribe(&c, "gw/other".into(), 0, None), 0x87);
        assert_eq!(b.subscribe(&c, "#".into(), 0, None), 0);
        assert_eq!(b.next(&mut c, 12).unwrap()[0], 49);
        assert!(b.next(&mut c, 12).is_none());
        assert_eq!(b.subscribe(&c, "+/_node".into(), 0, None), 0x87);
        assert_eq!(b.subscribe(&c, "$share/g/#".into(), 0, None), 0x9e);
        assert_eq!(b.subscribe(&c, "+/bad/#/x".into(), 0, None), 0x8f);
    }
    #[test]
    fn problem_information_opt_out() {
        let (mut b, _) = fixture();
        let mut request = connect("another");
        request.props = properties(&[23, 0], &[23]).unwrap();
        let (mut c, _) = b.open(&request, Rights::default(), 2, at(10));
        let mut p = publication("gw/valve");
        p.flags = 4;
        p.props.utf8 = true;
        p.value = vec![255];
        assert_eq!(b.route(&c, &p), Err(0x99));
        assert_eq!(b.finish(&mut c, &p, 0x99), [80, 3, 0, 1, 0x99]);
    }
    #[test]
    fn aliases_and_reasons() {
        let (mut b, mut c) = fixture();
        let mut p = publication("gw/valve");
        p.props.alias = Some(1);
        c.resolve(&mut p).unwrap();
        p.topic.clear();
        c.resolve(&mut p).unwrap();
        assert_eq!(b.route(&c, &p), Ok(([2; 16], "valve".into())));
        assert_eq!(b.route(&c, &publication("gw/_node")), Err(0x90));
        p.props.tlv.resize(1025, 0);
        assert_eq!(b.route(&c, &p), Err(0x95));
        p.props.tlv.clear();
        b.sessions.get_mut(&c.key).unwrap().rights.publish = Some(vec![]);
        assert_eq!(b.route(&c, &p), Err(0x87));
        let detailed = b.finish(&mut c, &p, 0x97);
        assert!(detailed.ends_with(b"Quota exceeded"));
        assert!(matches!(decode(64, &detailed[2..]), Ok(Packet::Ack(64, 1))));
        c.max = detailed.len() - 1;
        assert_eq!(b.finish(&mut c, &p, 0x97), [64, 3, 0, 1, 0x97]);
        p.flags |= 8;
        // A QoS 1 packet identifier is reusable after PUBACK, even with DUP.
        assert_eq!(b.duplicate(&c, &p), None);
        p.flags = 4;
        assert_eq!(b.finish(&mut c, &p, 0), [80, 3, 0, 1, 0]);
        assert_eq!(b.duplicate(&c, &p), Some(0));
        assert_eq!(
            b.control(&c, Packet::Ack(98, 1)).unwrap(),
            [112, 3, 0, 1, 0]
        );
        assert_eq!(b.duplicate(&c, &p), None);
    }
}

#[cfg(test)]
mod will_tests {
    use super::*;
    fn conn() -> Connect {
        Connect {
            clean: false,
            user: "u".into(),
            id: "app".into(),
            password: None,
            keep: 15,
            props: Props {
                expiry: Some(10),
                ..Default::default()
            },
            will: None,
        }
    }
    fn publish() -> Publish {
        Publish {
            topic: "me/w".into(),
            props: Props {
                delay: 15,
                ..Default::default()
            },
            value: b"bye".to_vec(),
            flags: 1,
            id: 0,
        }
    }
    #[test]
    fn will_delay_and_resume() {
        let mut b = Broker::new([1; 16], 16);
        b.names.insert("me".into(), [1; 16]);
        let (c, _) = b.open(&conn(), Rights::default(), 1, at(0));
        b.will(&c, publish(), 60, at(1)).unwrap();
        b.close(&c, at(1));
        assert!(!b.tick(at(10)));
        let (c, present) = b.open(&conn(), Rights::default(), 2, at(10));
        assert!(present);
        assert!(!b.tick(at(12)));
        b.will(&c, publish(), 60, at(13)).unwrap();
        b.close(&c, at(13));
        assert!(!b.tick(at(22)));
        assert!(b.tick(at(23)));
        assert_eq!(b.local.len(), 1);
        b.tick(at(83));
        assert!(b.local.is_empty());
    }
    /// D-21: a backward step of the wall clock by one hour moves neither the
    /// will delay nor the session expiry; the will's lifetime stays on Unix
    /// time.
    #[test]
    fn timers_ignore_wall_clock_steps() {
        let mut b = Broker::new([1; 16], 16);
        b.names.insert("me".into(), [1; 16]);
        // Monotonic 0 s, Unix 10_000 s; the wall clock then steps back 3600 s.
        let t = |mono: u64, unix: u64| Now {
            mono: mono * 1000,
            unix,
        };
        let (c, _) = b.open(&conn(), Rights::default(), 1, t(0, 10_000));
        b.will(&c, publish(), 60, t(0, 10_000)).unwrap();
        b.close(&c, t(0, 10_000));
        assert!(!b.tick(t(9, 10_000 - 3600 + 9)));
        assert!(b.tick(t(10, 10_000 - 3600 + 10)));
        // The will lives 60 s of Unix time from its publication.
        let expires = 10_000 - 3600 + 10 + 60;
        assert_eq!(b.local.values().next().unwrap().expires, expires);
        b.tick(t(11, expires));
        assert!(b.local.is_empty());
        // Session expiry of 10 s also runs on the monotonic clock.
        let (c, _) = b.open(&conn(), Rights::default(), 2, t(20, 10_000));
        b.close(&c, t(20, 10_000));
        b.tick(t(29, 10_000 - 3600));
        assert_eq!(b.sessions(), 1);
        b.tick(t(30, 10_000 - 3600));
        assert_eq!(b.sessions(), 0);
    }
    #[test]
    fn will_does_not_replace_signed_retained_value() {
        let mut b = Broker::new([1; 16], 16);
        b.names.insert("me".into(), [1; 16]);
        b.names.insert("other".into(), [2; 16]);
        let (mut c, _) = b.open(&conn(), Rights::default(), 1, at(0));
        let mut foreign = publish();
        foreign.topic = "other/w".into();
        assert_eq!(b.will(&c, foreign, 60, at(1)), Err(0x87));
        b.stored(
            ([1; 16], "w".into()),
            Record {
                value: Arc::new(b"signed".to_vec()),
                props: vec![],
                expires: 100,
                origin: 0,
                retain: true,
            },
        );
        b.subscribe(&c, "#".into(), 0, None);
        assert!(b.next(&mut c, 1).unwrap().ends_with(b"signed"));
        let mut p = publish();
        p.props.delay = 0;
        b.will(&c, p, 60, at(2)).unwrap();
        assert!(b.next(&mut c, 2).unwrap().ends_with(b"bye"));
        b.subscribe(&c, "#".into(), 0, None);
        assert!(b.next(&mut c, 3).unwrap().ends_with(b"signed"));
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;
    fn conn(id: &str) -> Connect {
        Connect {
            clean: false,
            user: "u".into(),
            id: id.into(),
            password: None,
            keep: 15,
            props: Props {
                expiry: Some(60),
                ..Default::default()
            },
            will: None,
        }
    }
    fn request(origin: u64, value: u8) -> Record {
        Record {
            retain: true,
            value: Arc::new(vec![value]),
            props: vec![],
            expires: 100,
            origin,
        }
    }
    /// Requests to this node reach a subscriber only while the gate (the
    /// target's current `accept_to`) allows them: live, in retained replay
    /// and in resumed retries.
    #[test]
    fn requests_follow_the_gate() {
        let own = [1; 16];
        let mut b = Broker::new(own, 16);
        b.names.insert("me".into(), own);
        let path = format!("_to/{}/cmd/run", hex(&own));
        let allowed = path.clone();
        b.gate(Box::new(move |a, p| a == [2; 16] && p == allowed));
        let gw = ([2; 16], path.clone());
        let other = ([3; 16], path.clone());
        b.stored(gw.clone(), request(0, 1));
        b.stored(other.clone(), request(0, 2));
        // A request topic is a service path: only an explicit filter.
        let filter = format!("+/_to/{}/cmd/#", hex(&own));
        let (mut c, _) = b.open(&conn("worker"), Rights::default(), 1, at(0));
        let sub = |b: &mut Broker, c: &Connection, f: &str| {
            b.control(c, Packet::Subscribe(1, None, vec![(f.into(), 1)]))
                .unwrap()
        };
        sub(&mut b, &c, "#");
        assert!(b.next(&mut c, 1).is_none());
        sub(&mut b, &c, &filter);
        let first = b.next(&mut c, 1).unwrap();
        assert!(first.ends_with(&[1]) && first.windows(32).any(|w| w == hex(&[2; 16]).as_bytes()));
        assert!(b.next(&mut c, 1).is_none());
        b.control(&c, Packet::Ack(64, 1)).unwrap();
        // Live: the refused author's new request stays undelivered.
        b.stored(other.clone(), request(0, 3));
        assert!(b.next(&mut c, 1).is_none());
        b.stored(gw.clone(), request(0, 4));
        assert!(b.next(&mut c, 1).unwrap().ends_with(&[4]));
        // A new manifest revokes the rule: the unacknowledged retry, a
        // live change and the retained replay all stop.
        b.gate(Box::new(|_, p| !p.starts_with("_to/")));
        b.close(&c, at(1));
        let (mut c, _) = b.open(&conn("worker"), Rights::default(), 2, at(1));
        assert!(b.next(&mut c, 1).is_none());
        b.stored(gw.clone(), request(0, 5));
        assert!(b.next(&mut c, 1).is_none());
        let (mut d, _) = b.open(&conn("late"), Rights::default(), 3, at(1));
        sub(&mut b, &d, &filter);
        assert!(b.next(&mut d, 1).is_none());
        // A grant offers a request stored before it to live subscribers.
        let allowed = path.clone();
        b.gate(Box::new(move |a, p| {
            a == [3; 16] && p == allowed || !p.starts_with("_to/")
        }));
        assert!(b.next(&mut d, 1).unwrap().ends_with(&[3]));
        assert!(b.next(&mut d, 1).is_none());
        // Other topics pass the gate.
        b.stored((own, "state".into()), request(0, 6));
        sub(&mut b, &d, "me/state");
        assert!(b.next(&mut d, 1).unwrap().ends_with(&[6]));
    }
    /// No property name is reserved: `rtsk-source` is an ordinary one.
    #[test]
    fn any_user_property_passes() {
        let mut b = Broker::new([1; 16], 16);
        b.names.insert("me".into(), [1; 16]);
        let (c, _) = b.open(&conn("app"), Rights::default(), 1, at(0));
        let mut raw = vec![38];
        field(&mut raw, b"rtsk-source");
        field(&mut raw, b"x");
        let p = Publish {
            topic: "me/cmd/run".into(),
            props: properties(&raw, &[38]).unwrap(),
            value: b"true".to_vec(),
            flags: 0,
            id: 0,
        };
        assert!(b.route(&c, &p).is_ok());
        assert!(b.will(&c, p, 60, at(1)).is_ok());
    }
}

#[cfg(test)]
mod filter_tests {
    use super::*;
    fn conn(id: &str, expiry: u32) -> Connect {
        Connect {
            clean: false,
            user: "u".into(),
            id: id.into(),
            password: None,
            keep: 15,
            props: Props {
                expiry: Some(expiry),
                ..Default::default()
            },
            will: None,
        }
    }
    fn sub(b: &mut Broker, c: &Connection, f: &str) {
        b.control(c, Packet::Subscribe(1, None, vec![(f.into(), 1)]))
            .unwrap();
    }
    fn unsub(b: &mut Broker, c: &Connection, f: &str) {
        b.control(c, Packet::Unsubscribe(1, vec![f.into()]))
            .unwrap();
    }
    fn set(list: &[&str]) -> Option<Set<String>> {
        Some(list.iter().map(|f| f.to_string()).collect())
    }
    fn broker() -> Broker {
        let mut b = Broker::new([1; 16], 64);
        b.set_names([("me".into(), [1; 16]), ("gw".into(), [2; 16])].into());
        b
    }
    #[test]
    fn filter_intersection() {
        let names = broker().names;
        for (a, b, expected) in [
            ("#", "gw/temp/#", Some("gw/temp/#")),
            ("a/+/c", "a/b/#", Some("a/b/c")),
            ("a/b", "+/b/#", Some("a/b")),
            ("a/b", "a/c", None),
            ("a/b", "a/b/+", None),
            ("a/b", "b/b", None),
            ("#", "+/_node", None),
        ] {
            assert_eq!(intersection(a, b, &names).as_deref(), expected);
            assert_eq!(intersection(b, a, &names).as_deref(), expected);
        }
        let id = format!("{}/temp", hex(&[2; 16]));
        assert_eq!(
            intersection("gw/#", &id, &names).as_deref(),
            Some("gw/temp")
        );
        // Alternating literals can exceed the path limit only in combination.
        let x = "x".repeat(64);
        let a = format!("gw/{x}/+/{x}/+");
        let b = format!("gw/+/{x}/+/{x}");
        assert_eq!(intersection(&a, &b, &names), None);
    }
    #[test]
    fn filter_union_stops_at_overflow() {
        let mut b = broker();
        let implied = format!("+/_to/{}/#", hex(&b.own));
        let mut rules = vec![implied.clone()];
        rules.extend((0..128).map(|i| format!("+/zone{i}/+")));
        let rights = Rights {
            subscribe: Some(rules),
            ..Default::default()
        };
        let (c, _) = b.open(&conn("a", 10), rights, 1, at(0));
        sub(&mut b, &c, &implied);
        sub(&mut b, &c, "gw/+/sensor0");
        assert_eq!(b.filters().len(), 129);
        sub(&mut b, &c, "gw/+/sensor1");
        let mut filters = b.filters();
        filters.remove(&implied);
        assert_eq!(filters.len(), 129);
    }
    #[test]
    fn filters_follow_subscribe_rights() {
        let mut b = broker();
        let rights = Rights {
            subscribe: Some(vec!["gw/temp/#".into(), "+/light".into(), "+/_node".into()]),
            ..Default::default()
        };
        let (c, _) = b.open(&conn("a", 10), rights, 1, at(0));
        sub(&mut b, &c, "#");
        let temp = format!("{}/temp/#", hex(&[2; 16]));
        assert_eq!(b.changed_filters(), set(&[&temp, "+/light"]));
        b.set_names(Names::new());
        assert_eq!(b.changed_filters(), set(&["+/light"]));
        b.close(&c, at(1));
        b.open(&conn("a", 10), Rights::default(), 2, at(2));
        assert_eq!(b.changed_filters(), set(&["#"]));
    }
    /// The union of all sessions' filters with names resolved to IDs; a
    /// filter two sessions hold stays until both drop it.
    #[test]
    fn union_and_unsubscribe() {
        let mut b = broker();
        let (me, gw) = (hex(&[1; 16]), hex(&[2; 16]));
        assert_eq!(b.changed_filters(), set(&[]));
        assert_eq!(b.changed_filters(), None);
        let (c, _) = b.open(&conn("a", 0), Rights::default(), 1, at(0));
        let (d, _) = b.open(&conn("b", 0), Rights::default(), 2, at(0));
        sub(&mut b, &c, "gw/temp/#");
        sub(&mut b, &c, "+/x");
        sub(&mut b, &d, "+/x");
        sub(&mut b, &d, "#");
        sub(&mut b, &d, &format!("{me}/y"));
        let gw_temp = format!("{gw}/temp/#");
        let me_y = format!("{me}/y");
        assert_eq!(b.changed_filters(), set(&["#", "+/x", &gw_temp, &me_y]));
        // Subscribing to a held filter again changes nothing.
        sub(&mut b, &d, "#");
        assert_eq!(b.changed_filters(), None);
        unsub(&mut b, &c, "+/x");
        assert_eq!(b.changed_filters(), set(&["#", "+/x", &gw_temp, &me_y]));
        unsub(&mut b, &d, "+/x");
        unsub(&mut b, &d, "#");
        assert_eq!(b.changed_filters(), set(&[&gw_temp, &me_y]));
        unsub(&mut b, &d, "nothing/held");
        assert_eq!(b.changed_filters(), None);
        // A session that ends without expiry takes its filters along.
        b.close(&c, at(1));
        assert_eq!(b.changed_filters(), set(&[&me_y]));
    }
    /// A disconnected session counts until it expires; a clean start
    /// drops the old session's filters.
    #[test]
    fn persistent_sessions_until_expiry() {
        let mut b = broker();
        b.changed_filters();
        let (c, _) = b.open(&conn("a", 10), Rights::default(), 1, at(0));
        sub(&mut b, &c, "+/x");
        b.changed_filters();
        b.close(&c, at(1));
        b.tick(at(10));
        assert_eq!(b.changed_filters(), None);
        assert_eq!(b.filters(), set(&["+/x"]).unwrap());
        b.tick(at(11));
        assert_eq!(b.changed_filters(), set(&[]));
        let (c, _) = b.open(&conn("a", 10), Rights::default(), 2, at(20));
        sub(&mut b, &c, "+/y");
        b.close(&c, at(21));
        b.changed_filters();
        let mut clean = conn("a", 10);
        clean.clean = true;
        b.open(&clean, Rights::default(), 3, at(22));
        assert_eq!(b.changed_filters(), set(&[]));
    }
    /// A name the current names do not resolve is left out; new names
    /// report the union again.
    #[test]
    fn names_resolve_again() {
        let mut b = broker();
        let (c, _) = b.open(&conn("a", 0), Rights::default(), 1, at(0));
        sub(&mut b, &c, "pump/x");
        sub(&mut b, &c, "gw/x");
        let gw = format!("{}/x", hex(&[2; 16]));
        assert_eq!(b.changed_filters(), set(&[&gw]));
        b.set_names([("pump".into(), [3; 16])].into());
        let pump = format!("{}/x", hex(&[3; 16]));
        assert_eq!(b.changed_filters(), set(&[&pump]));
    }
}
