//! Root-signed membership and the `accept_to` rules of remote writes (P4).
use crate::{consts::*, id::*, record::*};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub from: Vec<String>,
    pub paths: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub addr: Vec<SocketAddr>,
    #[serde(default)]
    pub accept_to: Vec<Rule>,
}
fn zero(v: &u64) -> bool {
    *v == 0
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub v: u8,
    pub network: String,
    #[serde(default, skip_serializing_if = "zero")]
    pub serial: u64,
    /// Sync period in seconds; absent means `SYNC_DEFAULT`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub sync: Option<u64>,
    pub root_keys: Vec<String>,
    pub nodes: Vec<Member>,
}
/// Default sync period in seconds and its bounds.
pub const SYNC_DEFAULT: u64 = 60;
pub const SYNC_MIN: u64 = 10;
pub const SYNC_MAX: u64 = 3600;
/// A present field must hold a value: `null` is not "absent".
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(d).map(Some)
}
pub fn valid_name(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn public(k: &str) -> Result<[u8; 32], String> {
    let b = unhex(k)?;
    if !VerifyingKey::from_bytes(&b).is_ok_and(|k| !k.is_weak()) {
        return Err("invalid public key".into());
    }
    Ok(b)
}
impl Member {
    pub fn id(&self) -> Id {
        id(&unhex(&self.key).expect("validated key"))
    }
    pub fn allows(&self, sender: &Member, path: &str) -> bool {
        self.accept_to.iter().any(|r| {
            r.from.iter().any(|s| {
                s == "*"
                    || s == &hex(&sender.id())
                    || (unhex::<16>(s).is_err() && s == &sender.name)
                    || s.strip_prefix("tag:")
                        .is_some_and(|t| sender.tags.iter().any(|a| a == t))
            }) && r.paths.iter().any(|pat| {
                let mut levels = path.split('/');
                for part in pat.split('/') {
                    if part == "#" {
                        return true;
                    }
                    if !levels.next().is_some_and(|p| part == "+" || p == part) {
                        return false;
                    }
                }
                levels.next().is_none()
            })
        })
    }
}
/// Whether the record topic `path` of `author` may reach applications: a
/// request `_to/<target>/<p>` only while the `accept_to` of the target in
/// `members` (the current manifest) allows the author for `p`; any other
/// topic always. The sender refuses such a write early, the broker of
/// every node checks it again on every delivery (P4).
pub fn accepts(members: &BTreeMap<Id, Member>, author: Id, path: &str) -> bool {
    let Some((to, p)) = target(path) else {
        return !path.starts_with("_to/");
    };
    members
        .get(&to)
        .zip(members.get(&author))
        .is_some_and(|(t, a)| t.allows(a, p))
}
impl Manifest {
    pub fn member(&self, a: Id) -> Option<&Member> {
        self.nodes.iter().find(|m| m.id() == a)
    }
    /// The sync period of the network in seconds.
    pub fn sync_period(&self) -> u64 {
        self.sync.unwrap_or(SYNC_DEFAULT)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.v != 1
            || self.serial == 0
            || !valid_name(&self.network)
            || !(1..=8).contains(&self.root_keys.len())
            || !(1..=250).contains(&self.nodes.len())
            || !self.sync.is_none_or(|s| (SYNC_MIN..=SYNC_MAX).contains(&s))
        {
            return Err("invalid manifest header or member count".into());
        }
        let mut keys = BTreeSet::new();
        let mut names = BTreeSet::new();
        for k in &self.root_keys {
            if !keys.insert(id(&public(k)?)) {
                return Err("duplicate root".into());
            }
        }
        for m in &self.nodes {
            if !keys.insert(id(&public(&m.key)?))
                || !valid_name(&m.name)
                || !names.insert(&m.name)
                || m.tags.len() > 32
                || !m.tags.iter().all(|t| valid_name(t))
                || m.addr.len() > 8
                || m.addr.iter().any(|a| a.ip().is_unspecified())
                || m.accept_to.len() > 32
            {
                return Err(format!("invalid or duplicate member {}", m.name));
            }
        }
        for m in &self.nodes {
            for r in &m.accept_to {
                if !(1..=32).contains(&r.from.len())
                    || !(1..=32).contains(&r.paths.len())
                    || !r.paths.iter().all(|p| valid_path(p, true))
                    || !r.from.iter().all(|s| {
                        s == "*"
                            || s.strip_prefix("tag:").is_some_and(valid_name)
                            || (unhex::<16>(s).is_err() && names.contains(s))
                            || unhex(s).is_ok_and(|a| self.member(a).is_some())
                    })
                {
                    return Err("invalid accept_to".into());
                }
            }
        }
        Ok(())
    }
    pub fn sign(&self, key: &SigningKey) -> Result<Vec<u8>, String> {
        self.validate()?;
        let value = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        if value.len() > MANIFEST_MAX
            || !self
                .root_keys
                .contains(&hex(key.verifying_key().as_bytes()))
        {
            return Err("manifest size or signing root".into());
        }
        Ok(Record::sign(
            key,
            self.serial,
            Write {
                path: "_manifest",
                expires: 0,
                flags: 0,
                props: &[],
                value: &value,
            },
        )?
        .raw
        .to_vec())
    }
    pub fn verify(bytes: &[u8], roots: &[String]) -> Result<Self, String> {
        Self::check(&Record::parse(bytes)?, roots).map_err(String::from)
    }
    pub fn check(r: &Record, roots: &[String]) -> Check<Self> {
        let k = roots
            .iter()
            .filter_map(|s| unhex(s).ok())
            .find(|b| id(b) == r.author)
            .ok_or(Reason::Root)?;
        if r.path != "_manifest"
            || r.value().len() > MANIFEST_MAX
            || r.flags != 0
            || r.expires != 0
            || !r.props().is_empty()
            || !r.verify(&k)
        {
            return Err(Reason::Manifest);
        }
        let m: Self = serde_json::from_slice(r.value()).map_err(|_| Reason::Manifest)?;
        if m.serial != r.seq || !m.root_keys.contains(&hex(&k)) || m.validate().is_err() {
            return Err(Reason::Manifest);
        }
        Ok(m)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    proptest::proptest! {#[test]fn fuzz(s in ".{0,1000}"){if let Ok(m)=serde_json::from_str::<Manifest>(&s){let _=m.validate();}}}
    /// A request reaches applications only while the target's current rule
    /// allows its author for its path; other topics always do.
    #[test]
    fn accepts_follows_the_target_rule() {
        let member = |i: u8, name: &str, rules: Vec<Rule>| {
            let k = SigningKey::from_bytes(&[i; 32]);
            let m = Member {
                key: hex(k.verifying_key().as_bytes()),
                name: name.into(),
                tags: vec!["gw".into()],
                addr: vec![],
                accept_to: rules,
            };
            (m.id(), m)
        };
        let rule = |from: &str, path: &str| Rule {
            from: vec![from.into()],
            paths: vec![path.into()],
        };
        let (a, ma) = member(1, "a", vec![]);
        let (b, mb) = member(2, "b", vec![rule("a", "cmd/#"), rule("tag:gw", "x/+")]);
        let mut members: BTreeMap<_, _> = [(a, ma.clone()), (b, mb)].into();
        let to = |p: &str| format!("_to/{}/{p}", hex(&b));
        for (path, ok) in [
            (to("cmd/run"), true),
            (to("cmd"), true),
            (to("x/y"), true),
            (to("x/y/z"), false),
            (to("other"), false),
            (format!("_to/{}/cmd", hex(&a)), false),
            (format!("_to/{}/cmd", hex(&[9; 16])), false),
            ("_to/junk/cmd".into(), false),
            ("cmd/run".into(), true),
            ("_node".into(), true),
        ] {
            assert_eq!(accepts(&members, a, &path), ok, "{path}");
        }
        // An author outside the manifest, and a rule removed by a new one.
        assert!(!accepts(&members, [9; 16], &to("cmd")));
        members.get_mut(&b).unwrap().accept_to.clear();
        assert!(!accepts(&members, a, &to("cmd")));
    }
    fn sample(sync: &str) -> String {
        let k = |i: u8| hex(SigningKey::from_bytes(&[i; 32]).verifying_key().as_bytes());
        format!(
            r#"{{"v":1,"network":"a","serial":1{sync},"root_keys":["{}"],"nodes":[{{"key":"{}","name":"n"}}]}}"#,
            k(1),
            k(2)
        )
    }
    /// `sync` is optional (default 60 s) and bounded to 10..=3600 whole seconds.
    #[test]
    fn sync_period_schema() {
        let load = |s: &str| {
            serde_json::from_str::<Manifest>(&sample(s))
                .map_err(|e| e.to_string())
                .and_then(|m| m.validate().map(|_| m))
        };
        assert_eq!(load("").unwrap().sync_period(), 60);
        assert_eq!(load(",\"sync\":10").unwrap().sync_period(), 10);
        assert_eq!(load(",\"sync\":3600").unwrap().sync_period(), 3600);
        for bad in ["9", "3601", "0", "-10", "60.5", "\"60\"", "null", "[]"] {
            assert!(load(&format!(",\"sync\":{bad}")).is_err(), "{bad}");
        }
        let m = load(",\"sync\":30").unwrap();
        assert!(serde_json::to_string(&m).unwrap().contains("\"sync\":30"));
        let m = load("").unwrap();
        assert!(!serde_json::to_string(&m).unwrap().contains("sync"));
    }
    #[test]
    fn names() {
        assert!(valid_name("a-9"));
        for n in ["", "-abc", "Z", "abc-"] {
            assert!(!valid_name(n))
        }
    }
}
