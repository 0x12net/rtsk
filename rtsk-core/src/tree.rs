//! The path hash tree of the base (PROTOCOL.md, Hash tree), after mb's
//! (S6): below the root one vertex per author, below it one per path
//! level. The hash of a vertex is the XOR of the hashes of the records
//! under it, its own included, so storing, replacing and removing a record
//! update only the vertices on its path. Children are kept in byte order of
//! their segments, which is the order sync lists them in.
//!
//! The tree knows nothing about lifetimes: the base decides which records
//! it holds (those more than TREE_MARGIN from expiry).
use crate::id::Id;
use std::collections::BTreeMap;
/// A vertex by its segments: none for the root, the author ID, then the
/// path levels.
pub type Path = Vec<Vec<u8>>;
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vertex {
    pub hash: Id,
    /// Records under the vertex, its own included.
    pub count: usize,
    /// Sequence and hash of the vertex's own record.
    pub own: Option<(u64, Id)>,
    pub children: BTreeMap<Vec<u8>, Vertex>,
}
fn xor(a: &mut Id, b: &Id) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y
    }
}
/// The vertex of topic `path` of `author`.
pub fn topic(author: &Id, path: &str) -> Path {
    let mut p = vec![author.to_vec()];
    p.extend(path.split('/').map(|l| l.as_bytes().to_vec()));
    p
}
/// The path of topic `rel` below vertex `v` (an author vertex or below).
pub fn join(v: &[Vec<u8>], rel: &str) -> String {
    let mut levels: Vec<&str> = v[1..]
        .iter()
        .map(|l| std::str::from_utf8(l).unwrap_or_default())
        .collect();
    if !rel.is_empty() {
        levels.push(rel)
    }
    levels.join("/")
}
impl Vertex {
    /// Every record under the vertex with its path relative to it (empty
    /// for its own), in byte order of the relative path.
    pub fn records(&self) -> Vec<(String, u64, Id)> {
        fn walk(v: &Vertex, rel: String, out: &mut Vec<(String, u64, Id)>) {
            if let Some((s, h)) = v.own {
                out.push((rel.clone(), s, h))
            }
            for (seg, c) in &v.children {
                let seg = String::from_utf8_lossy(seg);
                let next = if rel.is_empty() {
                    seg.into_owned()
                } else {
                    format!("{rel}/{seg}")
                };
                walk(c, next, out)
            }
        }
        let mut out = vec![];
        walk(self, String::new(), &mut out);
        out.sort();
        out
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tree {
    root: Vertex,
}
impl Tree {
    pub fn root(&self) -> Id {
        self.root.hash
    }
    pub fn len(&self) -> usize {
        self.root.count
    }
    pub fn is_empty(&self) -> bool {
        self.root.count == 0
    }
    pub fn get(&self, p: &[Vec<u8>]) -> Option<&Vertex> {
        p.iter().try_fold(&self.root, |v, s| v.children.get(s))
    }
    /// The sequence and hash of the record of a topic in the tree.
    pub fn own(&self, author: &Id, path: &str) -> Option<(u64, Id)> {
        self.get(&topic(author, path))?.own
    }
    /// Add the record `(seq, hash)` of a topic, replacing the one it holds.
    pub fn insert(&mut self, author: &Id, path: &str, seq: u64, hash: Id) {
        let p = topic(author, path);
        let old = self.get(&p).and_then(|v| v.own);
        if old == Some((seq, hash)) {
            return;
        }
        let mut delta = hash;
        if let Some((_, h)) = old {
            xor(&mut delta, &h)
        }
        let added = usize::from(old.is_none());
        let mut v = &mut self.root;
        for s in p {
            xor(&mut v.hash, &delta);
            v.count += added;
            v = v.children.entry(s).or_default();
        }
        xor(&mut v.hash, &delta);
        v.count += added;
        v.own = Some((seq, hash));
    }
    /// Take the record of a topic out; empty vertices go.
    pub fn remove(&mut self, author: &Id, path: &str) {
        fn walk(v: &mut Vertex, p: &[Vec<u8>], h: &Id) {
            xor(&mut v.hash, h);
            v.count -= 1;
            match p.split_first() {
                None => v.own = None,
                Some((s, rest)) => {
                    let c = v.children.get_mut(s).unwrap();
                    walk(c, rest, h);
                    if c.count == 0 {
                        v.children.remove(s);
                    }
                }
            }
        }
        let p = topic(author, path);
        if let Some((_, h)) = self.get(&p).and_then(|v| v.own) {
            walk(&mut self.root, &p, &h)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Vec<(Id, String, u64, Id)> {
        let mut out = vec![];
        for a in 1..4u8 {
            for (i, p) in ["a", "a/b", "a/b/c", "a-x", "x", "_node"]
                .iter()
                .enumerate()
            {
                let h = crate::id::hash(&[a, i as u8]);
                out.push(([a; 16], p.to_string(), i as u64 + 1, h))
            }
        }
        out
    }
    #[test]
    fn insert_replace_remove() {
        let mut t = Tree::default();
        let mut want = [0; 16];
        for (a, p, s, h) in sample() {
            t.insert(&a, &p, s, h);
            xor(&mut want, &h);
        }
        assert_eq!((t.root(), t.len()), (want, 18));
        let a = [2; 16];
        let v = t.get(&[a.to_vec(), b"a".to_vec()]).unwrap();
        assert_eq!(v.count, 3);
        // Children in byte order; relative paths in byte order.
        let rel: Vec<_> = t.get(&[a.to_vec()]).unwrap().records();
        let names: Vec<_> = rel.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(names, ["_node", "a", "a-x", "a/b", "a/b/c", "x"]);
        t.insert(&a, "a/b", 9, [7; 16]);
        assert_eq!(t.len(), 18);
        assert_eq!(t.own(&a, "a/b"), Some((9, [7; 16])));
        for (a, p, ..) in sample() {
            t.remove(&a, &p)
        }
        assert_eq!(t, Tree::default());
        t.remove(&a, "nothing");
        assert!(t.is_empty());
    }
    #[test]
    fn join_paths() {
        let v = topic(&[1; 16], "a/b");
        assert_eq!(join(&v, "c/d"), "a/b/c/d");
        assert_eq!(join(&v, ""), "a/b");
        assert_eq!(join(&v[..1], "x"), "x");
    }
}
