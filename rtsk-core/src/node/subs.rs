//! The own `_sub` and the members' current filters.
//!
//! The host reports the union of its MQTT sessions' filters whenever it
//! changes ([`Node::subscriptions`]); the node writes it as `_sub` when it
//! differs from the own `_sub` held (none counts as `[]`) and has not
//! changed for SUB_DEBOUNCE, at the latest SUB_START after the first change
//! not yet written, never before SUB_START after the start: clients that
//! reconnect after a restart restore their filters first. Like `_node` it
//! is written again once half of its lifetime has passed.
use super::*;
use crate::sub;

pub(super) struct Subs {
    /// The own `_sub` value the host's union calls for.
    value: String,
    /// Monotonic milliseconds of its last change, and of the first change
    /// not yet written.
    changed: u64,
    first: Option<u64>,
    /// Monotonic milliseconds before which a failed write is not retried.
    retry: u64,
    /// The parsed filters of each member's `_sub`, by its record hash.
    cache: BTreeMap<Id, (Id, Arc<[String]>)>,
}
impl Default for Subs {
    fn default() -> Self {
        Self {
            value: "[]".into(),
            changed: 0,
            first: None,
            retry: 0,
            cache: Default::default(),
        }
    }
}
impl Node {
    /// The union of the filters of the MQTT sessions, sessions that are
    /// disconnected but not yet expired included, with each first level a
    /// member ID in lowercase hex, `+` or a lone `#`. The host reports it
    /// when it changes; it is written by [`Node::tick`].
    pub fn subscriptions(&mut self, now: Now, filters: impl IntoIterator<Item = String>) {
        self.at(now);
        let (value, over) = sub::value(self.db.own, filters);
        if value == self.subs.value {
            return;
        }
        if over {
            self.log(
                "sub",
                json!({"level":"warn","reason":"more than SUB_MAX bytes or SUB_FILTERS filters, announcing # and every request"}),
            );
        }
        self.subs.value = value;
        self.subs.changed = self.now;
        self.subs.first.get_or_insert(self.now);
    }
    /// Write the own `_sub` when it is due.
    pub(super) fn sub_tick(&mut self) {
        if !self.announced
            || self.now < self.start + SUB_START
            || self.now < self.subs.retry
            || self.behind()
        {
            return;
        }
        let held = self.db.get(self.db.own, "_sub");
        let differs = held.map_or(&b"[]"[..], |r| r.value()) != self.subs.value.as_bytes();
        let aging = held.is_some_and(|r| r.expires <= self.unix + APP_TTL / 2);
        if differs {
            let first = *self.subs.first.get_or_insert(self.now);
            if self.now < self.subs.changed + SUB_DEBOUNCE && self.now < first + SUB_START {
                return;
            }
        } else {
            self.subs.first = None;
            if !aging {
                return;
            }
        }
        let value = std::mem::take(&mut self.subs.value);
        let result = self.write(Write {
            path: "_sub",
            value: value.as_bytes(),
            expires: self.unix + APP_TTL,
            props: &[],
            flags: 2,
        });
        self.subs.value = value;
        match result {
            Ok(_) => self.subs.first = None,
            Err(e) => {
                self.subs.retry = self.now + SUB_DEBOUNCE;
                self.log("sub", json!({"level":"error","reason":e}));
            }
        }
    }
    /// Keep the parsed filters of a stored `_sub` and catch its member up
    /// on the records only its new filters match.
    pub(super) fn sub_stored(&mut self, r: &Record) {
        self.sub_cache(r);
        let members = &self.db.members;
        self.subs.cache.retain(|a, _| members.contains_key(a));
        self.push_interest(r.author)
    }
    fn sub_cache(&mut self, r: &Record) {
        if let Ok(list) = sub::parse(r.value()) {
            self.subs.cache.insert(r.author, (r.hash, list.into()));
        }
    }
    /// The members' `_sub` records a snapshot restored, into the cache.
    pub(super) fn sub_restored(&mut self) {
        let list: Vec<Record> = (self.db.members.keys())
            .filter_map(|a| self.db.get(*a, "_sub"))
            .cloned()
            .collect();
        for r in &list {
            self.sub_cache(r);
            // The restored value is the one of the last interest catch-up.
            if r.author != self.db.own {
                let filters = self.filters(r.author);
                self.push.last.insert(r.author, (None, filters));
            }
        }
    }
    /// Whether the current `_sub` of `member` matches the record `path` of
    /// `author`: one of its filters or the implied `+/_to/<member>/#`. A
    /// member without a valid unexpired `_sub` matches only the implied one.
    pub fn subscribed(&self, member: Id, author: Id, path: &str) -> bool {
        if sub::implied(member, path) {
            return true;
        }
        let Some(r) = (self.db.get(member, "_sub")).filter(|r| r.expires > self.unix) else {
            return false;
        };
        let any = |list: &[String]| list.iter().any(|f| sub::matches(f, author, path));
        match self.subs.cache.get(&member) {
            Some((h, list)) if *h == r.hash => any(list),
            // A `_sub` restored from a snapshot.
            _ => sub::parse(r.value()).is_ok_and(|l| any(&l)),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use crate::db::tests::rec;
    fn held(n: &Node) -> Option<(u64, String)> {
        let r = n.db.get(n.db.own, "_sub")?;
        Some((r.seq, String::from_utf8(r.value().to_vec()).unwrap()))
    }
    fn report(n: &mut Node, t: u64, filters: &[&str]) {
        n.subscriptions(ms(t), filters.iter().map(|f| f.to_string()))
    }
    fn tick(n: &mut Node, t: u64) -> Option<(u64, String)> {
        n.tick(ms(t));
        held(n)
    }
    /// SUB_START after the start, then SUB_DEBOUNCE of quiet, at the
    /// latest SUB_START after the first unwritten change; an unchanged
    /// union writes nothing.
    #[test]
    fn debounce_and_start() {
        let (mut a, _) = starting_pair();
        // Started at 10 s: an empty union and no `_sub` held agree.
        assert_eq!(tick(&mut a, 20000), None);
        report(&mut a, 21000, &["+/x"]);
        assert_eq!(tick(&mut a, 21900), None);
        let (seq, v) = tick(&mut a, 22000).unwrap();
        assert_eq!(v, r#"["+/x"]"#);
        // Quiet for SUB_DEBOUNCE after the last change.
        report(&mut a, 30000, &["+/y"]);
        report(&mut a, 30900, &["+/z", "+/y", "+/y"]);
        assert_eq!(tick(&mut a, 31500).unwrap().0, seq);
        let (seq, v) = tick(&mut a, 31900).unwrap();
        assert_eq!(v, r#"["+/y","+/z"]"#);
        // A union that churns is written SUB_START after its first change.
        for t in (40000..50000).step_by(500) {
            report(&mut a, t, &[if t % 1000 == 0 { "+/p" } else { "+/q" }]);
            assert_eq!(tick(&mut a, t).unwrap().0, seq, "{t}");
        }
        let (seq, v) = tick(&mut a, 50000).unwrap();
        assert_eq!(v, r#"["+/q"]"#);
        // A change and back before the debounce writes nothing.
        report(&mut a, 60000, &["+/r"]);
        report(&mut a, 60500, &["+/q"]);
        assert_eq!(tick(&mut a, 70000).unwrap().0, seq);
        // Removal on unsubscribe is a change like any other.
        report(&mut a, 80000, &[]);
        assert_eq!(tick(&mut a, 81000).unwrap().1, "[]");
    }
    /// Nothing before SUB_START after the start, however quiet.
    #[test]
    fn nothing_before_start() {
        let (mut a, _) = starting_pair();
        report(&mut a, 10000, &["+/x"]);
        assert_eq!(tick(&mut a, 19999), None);
        assert_eq!(tick(&mut a, 20000).unwrap().1, r#"["+/x"]"#);
    }
    /// Past SUB_FILTERS or SUB_MAX the node announces `#` and every
    /// request with a warning;
    /// the implied filter and invalid ones are never listed.
    #[test]
    fn overflow_to_everything() {
        let (mut a, _) = starting_pair();
        let implied = format!("+/_to/{}/#", hex(&a.db.own));
        report(&mut a, 10000, &[&implied, "gw/x", "+/x"]);
        assert_eq!(tick(&mut a, 20000).unwrap().1, r#"["+/x"]"#);
        a.out.clear();
        let many: Vec<_> = (0..=SUB_FILTERS).map(|i| format!("+/x{i}")).collect();
        a.subscriptions(ms(30000), many);
        assert!(
            a.out.iter().any(
                |c| matches!(c, Command::Log(v) if v["event"] == "sub" && v["level"] == "warn")
            )
        );
        assert_eq!(tick(&mut a, 31000).unwrap().1, r##"["#","+/_to/+/#"]"##);
    }
    /// Like `_node`, `_sub` is written again at half its lifetime.
    #[test]
    fn rewritten_at_half_life() {
        let (mut a, _) = starting_pair();
        report(&mut a, 10000, &["+/x"]);
        let (seq, _) = tick(&mut a, 20000).unwrap();
        assert_eq!(tick(&mut a, 20000 + APP_TTL * 500 - 1000).unwrap().0, seq);
        let (later, v) = tick(&mut a, 20000 + APP_TTL * 500).unwrap();
        assert!(later > seq && v == r#"["+/x"]"#);
    }
    fn sub_record(k: u8, seq: u64, value: &[u8], expires: u64) -> Record {
        Record::sign(
            &key(k),
            seq,
            Write {
                path: "_sub",
                value,
                props: &[],
                flags: 2,
                expires,
            },
        )
        .unwrap()
    }
    /// A received `_sub` is a sorted array of valid filters within SUB_MAX
    /// and SUB_FILTERS, else `format`; it lies outside the topic quota.
    #[test]
    fn received_values_are_checked() {
        let (mut a, _) = pair();
        let big: Vec<_> = (0..40)
            .map(|i| format!("+/{i:02}/{0}/{0}", "y".repeat(60)))
            .collect();
        let big = serde_json::to_vec(&big).unwrap();
        assert!(big.len() > SUB_MAX);
        let many: Vec<_> = (100..=100 + SUB_FILTERS)
            .map(|i| format!("+/{i}"))
            .collect();
        for (seq, bad) in [
            (1, big),
            (2, serde_json::to_vec(&many).unwrap()),
            (3, br#"["+/b","+/a"]"#.to_vec()),
            (4, br#"["gw/a"]"#.to_vec()),
            (5, br#"{}"#.to_vec()),
        ] {
            let r = sub_record(3, seq, &bad, 1000);
            assert_eq!(a.ingest(&r.raw), Err(Reason::Format), "{seq}");
        }
        for i in 0..QUOTA_TOPICS as u64 {
            let r = rec(&key(3), 10 + i, &format!("t{i}"), 1000);
            a.ingest(&r.raw).unwrap();
        }
        let r = sub_record(3, 1000, br#"["+/a"]"#, 1000);
        assert_eq!(a.ingest(&r.raw), Ok(()));
    }
    /// A member's current `_sub` and the implied filter decide; without a
    /// valid unexpired `_sub` only the implied one matches.
    #[test]
    fn matcher() {
        let (mut a, b) = pair();
        let (own, m) = (a.db.own, b.db.own);
        let to_m = format!("_to/{}/cmd", hex(&m));
        assert!(a.subscribed(m, own, &to_m) && !a.subscribed(m, own, "x"));
        let filters = format!(r#"["+/x/#","{}/y"]"#, hex(&own));
        let r = sub_record(3, 1, filters.as_bytes(), 1000);
        a.ingest(&r.raw).unwrap();
        assert!(a.subscribed(m, own, "x") && a.subscribed(m, m, "x/1/2"));
        assert!(a.subscribed(m, own, "y") && !a.subscribed(m, m, "y"));
        assert!(!a.subscribed(m, own, "z") && !a.subscribed(own, own, "x"));
        assert!(a.subscribed(m, own, &to_m));
        // Without the cache.
        a.subs.cache.clear();
        assert!(a.subscribed(m, own, "x/1") && !a.subscribed(m, own, "z"));
        // A restored snapshot fills it.
        let r = restart_from(&a, &a.snapshot(), 9, 12000);
        assert_eq!(
            r.subs.cache.get(&m).map(|c| c.0),
            Some(a.db.get(m, "_sub").unwrap().hash)
        );
        // A newer value replaces it; an expired one matches nothing.
        let r = sub_record(3, 2, br##"["#"]"##, 1000);
        a.ingest(&r.raw).unwrap();
        assert!(a.subscribed(m, own, "z") && !a.subscribed(m, own, "_node"));
        a.tick(ms(1000 * 1000));
        assert!(!a.subscribed(m, own, "z") && a.subscribed(m, own, &to_m));
    }
}
