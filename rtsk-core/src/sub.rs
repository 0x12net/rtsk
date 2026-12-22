//! The `_sub` value: the union of a node's MQTT subscription filters, which
//! its authors match their pushes against (PROTOCOL.md, Subscriptions).
//!
//! A value is a JSON array of filters sorted by bytes without duplicates,
//! at most SUB_MAX bytes and SUB_FILTERS filters. A filter is a lone `#` or
//! `<first>/<levels>`, where the first level is `+` or a member ID in
//! lowercase hex (names are resolved by the announcing node) and the
//! further levels are as the broker accepts them. Matching follows the
//! broker: `+` is one level, a final `#` zero or more, and a service path
//! only matches a filter whose first path level is a service one.
use crate::{consts::*, id::*, record::*};

/// The value written when the union exceeds SUB_MAX or SUB_FILTERS:
/// every application record and every request, so requests to other
/// members still arrive by push.
pub const OVERFLOW: &str = r##"["#","+/_to/+/#"]"##;

fn level(x: &str) -> bool {
    (1..=64).contains(&x.len())
        && x.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
/// A filter as a `_sub` value may hold it.
pub fn valid(f: &str) -> bool {
    let Some((a, path)) = f.split_once('/') else {
        return f == "#";
    };
    if a != "+" && unhex::<16>(a).is_err() {
        return false;
    }
    let p = path.strip_suffix("/#").unwrap_or(path);
    let ext = p.starts_with("_to/");
    path == "#"
        || p.len() <= if ext { 292 } else { 255 }
            && p.split('/').count() <= if ext { 18 } else { 16 }
            && p.split('/').all(|x| x == "+" || level(x))
}
/// Whether filter `f` matches the record path `path` of `author`.
pub fn matches(f: &str, author: Id, path: &str) -> bool {
    let (a, p) = f.split_once('/').unwrap_or(("+", "#"));
    if a != "+" && unhex::<16>(a).ok() != Some(author)
        || path.starts_with('_') && !p.starts_with('_')
    {
        return false;
    }
    let mut l = path.split('/');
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
/// Whether `path` matches the filter `+/_to/<member>/#` every `_sub` of
/// `member` implies.
pub fn implied(member: Id, path: &str) -> bool {
    target(path).is_some_and(|(t, _)| t == member)
}
/// The filters of a received `_sub` value, or `format`.
pub fn parse(v: &[u8]) -> Check<Vec<String>> {
    if v.len() > SUB_MAX {
        return Err(Reason::Format);
    }
    let list: Vec<String> = serde_json::from_slice(v).map_err(|_| Reason::Format)?;
    if list.len() > SUB_FILTERS
        || !list.windows(2).all(|w| w[0] < w[1])
        || !list.iter().all(|f| valid(f))
    {
        return Err(Reason::Format);
    }
    Ok(list)
}
/// The own `_sub` value for the union `filters` of the node `own`: invalid
/// filters and the implied one left out, sorted and deduplicated; `["#"]`
/// and `true` past SUB_MAX or SUB_FILTERS.
pub fn value(own: Id, filters: impl IntoIterator<Item = String>) -> (String, bool) {
    let implied = format!("+/_to/{}/#", hex(&own));
    let list: std::collections::BTreeSet<String> = filters
        .into_iter()
        .filter(|f| valid(f) && *f != implied)
        .collect();
    let v = serde_json::to_string(&list).unwrap();
    if list.len() > SUB_FILTERS || v.len() > SUB_MAX {
        (OVERFLOW.into(), true)
    } else {
        (v, false)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const A: Id = [0xab; 16];
    #[test]
    fn filters() {
        let a = hex(&A);
        for f in [
            "#".to_string(),
            "+/#".into(),
            format!("{a}/#"),
            format!("{a}/temp/+"),
            "+/_node".into(),
            format!("+/_to/{a}/cmd/#"),
        ] {
            assert!(valid(&f), "{f}");
        }
        for f in [
            "".to_string(),
            "+".into(),
            "gw/temp".into(),
            a.to_uppercase() + "/x",
            "+/a/#/b".into(),
            "+/{self}".into(),
            "+/a//b".into(),
            format!("+/{}", "x".repeat(65)),
        ] {
            assert!(!valid(&f), "{f}");
        }
    }
    #[test]
    fn matching() {
        let a = hex(&A);
        let b = [1; 16];
        assert!(matches("#", A, "x/y") && !matches("#", A, "_node"));
        assert!(matches("+/x/#", A, "x") && matches("+/x/#", b, "x/y/z"));
        assert!(matches(&format!("{a}/x/+"), A, "x/y"));
        assert!(!matches(&format!("{a}/x/+"), b, "x/y"));
        assert!(!matches(&format!("{a}/x/+"), A, "x/y/z"));
        assert!(!matches("+/x", A, "x/y"));
        assert!(matches("+/_node", A, "_node") && !matches("+/+", A, "_node"));
        let to = format!("_to/{}/cmd", hex(&b));
        assert!(implied(b, &to) && !implied(A, &to) && !implied(b, "cmd"));
    }
    #[test]
    fn values() {
        let a = hex(&A);
        let (v, over) = value(
            A,
            [
                "b/#".to_string(),
                "+/x".into(),
                "+/x".into(),
                "gw/x".into(),
                format!("+/_to/{a}/#"),
            ],
        );
        assert_eq!((v.as_str(), over), (r#"["+/x"]"#, false));
        assert_eq!(parse(v.as_bytes()), Ok(vec!["+/x".to_string()]));
        assert_eq!(value(A, []).0, "[]");
        // The overflow value is a valid one.
        assert!(parse(OVERFLOW.as_bytes()).is_ok());
        assert!(matches("+/_to/+/#", A, &format!("_to/{}/x", hex(&[1; 16]))));
        let many = (0..=SUB_FILTERS).map(|i| format!("+/x{i}"));
        assert_eq!(value(A, many), (OVERFLOW.into(), true));
        let long = (0..40).map(|i| format!("+/{i}/{0}/{0}", "y".repeat(60)));
        assert_eq!(value(A, long), (OVERFLOW.into(), true));
        for bad in [
            &br#"{"a":1}"#[..],
            br#"["+/b","+/a"]"#,
            br#"["+/a","+/a"]"#,
            br#"["gw/a"]"#,
            br#"[1]"#,
        ] {
            assert_eq!(parse(bad), Err(Reason::Format));
        }
    }
}
