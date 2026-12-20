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
        && (path == "#" || p.split('/').all(|x| x == "+" || level(x)))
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
fn intersects(a: &str, b: &str, names: &Names) -> bool {
    let (x, p) = parts(a);
    let (y, q) = parts(b);
    if x != "+"
        && y != "+"
        && x != y
        && (resolve(x, names).is_none() || resolve(x, names) != resolve(y, names))
        || p.starts_with('_') != q.starts_with('_')
    {
        return false;
    }
    let (mut l, mut r) = (p.split('/'), q.split('/'));
    loop {
        match (l.next(), r.next()) {
            (Some("#"), _) | (_, Some("#")) | (None, None) => return true,
            (Some(a), Some(b)) if a == b || a == "+" || b == "+" => {}
            _ => return false,
        }
    }
}
fn allowed(acl: &Option<Vec<String>>, t: &Topic, n: &Names) -> bool {
    acl.as_ref()
        .is_none_or(|list| list.iter().any(|f| matches(f, t, n)))
}
struct Will {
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
    until: u64,
    rights: Rights,
    subs: Map<String, (u8, Option<u32>)>,
    dirty: Map<Topic, Delivery>,
    pending: Map<u16, (Topic, bool)>,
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
    q1: Vec<u8>,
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
pub struct Record {
    pub value: Arc<dyn AsRef<[u8]> + Send + Sync>,
    pub props: Vec<u8>,
    pub retain: bool,
    pub expires: u64,
    pub origin: u64,
}
pub struct Broker {
    pub names: Names,
    own: Id,
    db: Map<Topic, Record>,
    // Local wills are never signed, forwarded or included in snapshots.
    local: Map<Topic, Record>,
    sessions: Map<Key, Session>,
    index: Map<String, Set<(Key, String)>>,
    limit: usize,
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
        }
    }
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }
    pub fn clients(&self) -> usize {
        self.sessions.values().filter(|s| s.online != 0).count()
    }
    pub fn prune(&mut self, keep: impl Fn(Id, &str) -> bool) {
        self.db.retain(|(id, p), _| keep(*id, p));
        if !self.names.values().any(|id| *id == self.own) {
            self.local.clear();
            for s in self.sessions.values_mut() {
                s.will = None
            }
        }
        for s in self.sessions.values_mut() {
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
        now: u64,
    ) -> (Connection, bool) {
        let key: Key = (c.user.as_str().into(), c.id.as_str().into());
        self.tick(now);
        if c.clean
            && let Some(w) = self.sessions.get_mut(&key).and_then(|s| s.will.take())
        {
            self.emit(w, now)
        }
        let expired: Vec<_> = self
            .sessions
            .iter()
            .filter(|(k, s)| (s.online == 0 && s.until <= now) || c.clean && **k == key)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.remove(&k)
        }
        let present = self.sessions.contains_key(&key);
        let s = self.sessions.entry(key.clone()).or_default();
        // Sessions resume current values with fresh packet identifiers.
        s.will = None;
        for (_, (topic, local)) in std::mem::take(&mut s.pending) {
            s.dirty.entry(topic).or_insert(Delivery {
                replay: false,
                local,
            });
        }
        s.online = token;
        s.rights = rights;
        (
            Connection {
                token,
                key,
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
    pub fn will(&mut self, c: &Connection, p: Publish, ttl: u64, now: u64) -> Result<(), u8> {
        let topic = self.route(c, &p)?;
        if topic.0 != self.own {
            return Err(0x87);
        }
        let delay = p.props.delay.min(c.expiry);
        let w = Will {
            due: now.saturating_add(delay.into()),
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
            self.emit(w, now)
        } else {
            self.sessions.get_mut(&c.key).unwrap().will = Some(w)
        }
        Ok(())
    }
    fn emit(&mut self, mut w: Will, now: u64) {
        if !self.names.values().any(|id| *id == self.own) {
            return;
        }
        w.record.expires = now.saturating_add(w.record.expires);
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
    pub fn tick(&mut self, now: u64) -> bool {
        self.local.retain(|_, v| v.expires > now);
        let mut due = vec![];
        for s in self.sessions.values_mut() {
            if let Some(w) = s.will.take_if(|w| w.due <= now) {
                due.push(w)
            }
        }
        let wake = !due.is_empty();
        for w in due {
            self.emit(w, now)
        }
        let expired: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.online == 0 && s.until <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.remove(&k)
        }
        wake
    }
    pub fn close(&mut self, c: &Connection, now: u64) {
        if !self.active(c) {
            return;
        }
        if c.expiry == 0 {
            self.remove(&c.key);
            return;
        }
        let s = self.sessions.get_mut(&c.key).unwrap();
        s.online = 0;
        s.until = now.saturating_add(c.expiry.into());
        if self.sessions.len() > 256
            && let Some((k, _)) = self
                .sessions
                .iter()
                .filter(|(_, s)| s.online == 0)
                .min_by_key(|(_, s)| s.until)
        {
            let k = k.clone();
            if let Some(w) = self.sessions.get_mut(&k).and_then(|s| s.will.take()) {
                self.emit(w, now)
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
        } else if p.flags & 14 == 10 {
            c.q1.get(p.id as usize).copied().filter(|v| *v != 255)
        } else {
            None
        }
    }
    pub fn finish(&mut self, c: &mut Connection, p: &Publish, code: u8) -> Vec<u8> {
        match p.flags & 6 {
            2 => {
                if c.q1.len() <= p.id as usize {
                    c.q1.resize(p.id as usize + 1, 255)
                }
                c.q1[p.id as usize] = code;
                ack(64, p.id, &[code])
            }
            4 => {
                if code < 128 && self.active(c) {
                    self.sessions.get_mut(&c.key).unwrap().q2.insert(p.id);
                }
                ack(80, p.id, &[code])
            }
            _ => vec![],
        }
    }
    fn subscribe(&mut self, c: &Connection, f: String, opt: u8, sub: Option<u32>) -> u8 {
        if f.starts_with("$share/") {
            return 0x9e;
        }
        if f.starts_with("{self}/") || !valid(&f) {
            return 0x8f;
        }
        let total: usize = self.sessions.values().map(|s| s.subs.len()).sum();
        let s = self.sessions.get_mut(&c.key).unwrap();
        if s.rights
            .subscribe
            .as_ref()
            .is_some_and(|acl| !acl.iter().any(|a| intersects(a, &f, &self.names)))
        {
            return 0x87;
        }
        if !s.subs.contains_key(&f) && (total >= self.limit || s.subs.len() >= 1024) {
            return 0x97;
        }
        let new = s.subs.insert(f.clone(), (opt, sub)).is_none();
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
                        s.pending.remove(&id);
                        Ok(vec![])
                    }
                    98 => Ok(ack(112, id, &[if s.q2.remove(&id) { 0 } else { 146 }])),
                    _ => Err(0x82),
                }
            }
            _ => Err(0x82),
        }
    }
    pub fn next(&mut self, c: &mut Connection, now: u64) -> Option<Vec<u8>> {
        if !self.active(c) {
            return None;
        }
        let s = self.sessions.get_mut(&c.key)?;
        while s.pending.len() < c.receive {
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
            if r.expires != 0 {
                props.push(2);
                props.extend(((r.expires - now).min(u32::MAX as u64) as u32).to_be_bytes())
            }
            let mut b = vec![];
            let alias = c.out.get(&t).copied();
            let new = alias.is_none() && c.out.len() < c.alias_max;
            if new || alias.is_some() {
                props.push(35);
                props.extend(alias.unwrap_or(c.out.len() as u16 + 1).to_be_bytes())
            }
            if alias.is_some() {
                field(&mut b, &[])
            } else {
                field(&mut b, format!("{}/{}", hex(&t.0), t.1).as_bytes())
            }
            if q > 0 {
                loop {
                    c.next = c.next.wrapping_add(1);
                    if c.next != 0 && !s.pending.contains_key(&c.next) {
                        break;
                    }
                }
                b.extend(c.next.to_be_bytes())
            }
            var(&mut b, props.len());
            b.extend(props);
            b.extend_from_slice(r.value.as_ref().as_ref());
            let bytes = packet(48 | q << 1 | retain as u8, &b);
            if bytes.len() > c.max {
                continue;
            }
            if new {
                c.out.insert(t.clone(), c.out.len() as u16 + 1);
            }
            if q > 0 {
                s.pending.insert(c.next, (t, local));
            }
            return Some(bytes);
        }
        None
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
        let (c, _) = b.open(&connect("app"), Rights::default(), 1, 10);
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
        let (_, present) = b.open(&connect("other"), Rights::default(), 2, 11);
        assert!(!present && b.active(&c));
        let (d, present) = b.open(&connect("app"), Rights::default(), 3, 12);
        assert!(present && !b.active(&c));
        b.close(&c, 15);
        assert!(b.active(&d));
        b.close(&d, 16);
        assert!(!b.open(&connect("app"), Rights::default(), 4, 36).1)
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
        assert_eq!(b.finish(&mut c, &p, 0x97), [64, 3, 0, 1, 0x97]);
        p.flags |= 8;
        assert_eq!(b.duplicate(&c, &p), Some(0x97));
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
        let (c, _) = b.open(&conn(), Rights::default(), 1, 0);
        b.will(&c, publish(), 60, 1).unwrap();
        b.close(&c, 1);
        assert!(!b.tick(10));
        let (c, present) = b.open(&conn(), Rights::default(), 2, 10);
        assert!(present);
        assert!(!b.tick(12));
        b.will(&c, publish(), 60, 13).unwrap();
        b.close(&c, 13);
        assert!(!b.tick(22));
        assert!(b.tick(23));
        assert_eq!(b.local.len(), 1);
        b.tick(83);
        assert!(b.local.is_empty());
    }
    #[test]
    fn will_does_not_replace_signed_retained_value() {
        let mut b = Broker::new([1; 16], 16);
        b.names.insert("me".into(), [1; 16]);
        b.names.insert("other".into(), [2; 16]);
        let (mut c, _) = b.open(&conn(), Rights::default(), 1, 0);
        let mut foreign = publish();
        foreign.topic = "other/w".into();
        assert_eq!(b.will(&c, foreign, 60, 1), Err(0x87));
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
        b.will(&c, p, 60, 2).unwrap();
        assert!(b.next(&mut c, 2).unwrap().ends_with(b"bye"));
        b.subscribe(&c, "#".into(), 0, None);
        assert!(b.next(&mut c, 3).unwrap().ends_with(b"signed"));
    }
}
