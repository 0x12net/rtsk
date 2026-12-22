//! The trust file `<data>/trust.json`: the trusted root keys, the accepted
//! manifest record verbatim and the rollback floor (its serial and record
//! hash). `rtsk join` writes it from the invite; every accepted manifest
//! replaces it whole by atomic replacement, and its `root_keys` become the
//! trusted roots. Nothing else keeps a manifest or roots, so the node
//! starts from exactly what it last accepted.
use crate::admin::SIGNED_MAX;
use base64::{Engine, engine::general_purpose::STANDARD};
use rtsk_core::{
    id::{hex, unhex},
    manifest::Manifest,
    record::Record,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const FILE: &str = "trust.json";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    roots: Vec<String>,
    serial: u64,
    hash: String,
    manifest: String,
}
/// The file for a manifest accepted under `roots`.
pub fn encode(roots: &[String], raw: &[u8]) -> Result<Vec<u8>, String> {
    let r = Record::parse(raw).map_err(String::from)?;
    let t = Trust {
        roots: roots.to_vec(),
        serial: r.seq,
        hash: hex(&r.hash),
        manifest: STANDARD.encode(raw),
    };
    let mut b = serde_json::to_vec_pretty(&t).map_err(|e| e.to_string())?;
    b.push(b'\n');
    Ok(b)
}
/// The trusted roots and the manifest record, which verifies under them.
pub fn decode(bytes: &[u8]) -> Result<(Vec<String>, Vec<u8>), String> {
    let t: Trust = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let mut seen = std::collections::BTreeSet::new();
    if !(1..=8).contains(&t.roots.len())
        || t.roots
            .iter()
            .any(|k| unhex::<32>(k).is_err() || !seen.insert(k))
    {
        return Err("invalid roots".into());
    }
    let raw = STANDARD
        .decode(&t.manifest)
        .map_err(|_| "invalid manifest encoding")?;
    let r = Record::parse(&raw).map_err(String::from)?;
    if r.seq != t.serial || hex(&r.hash) != t.hash {
        return Err("manifest does not match its serial and hash".into());
    }
    Manifest::check(&r, &t.roots).map_err(String::from)?;
    Ok((t.roots, raw))
}
/// The trust file of a data directory; any failure stops the start.
pub fn read(data: &Path) -> Result<(Vec<String>, Vec<u8>), String> {
    let limit = SIGNED_MAX.div_ceil(3) * 4 + 4096;
    crate::keys::limited(&data.join(FILE), limit)
        .and_then(|b| decode(&b))
        .map_err(|e| format!("{FILE}: {e}; run rtsk join"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rtsk_core::manifest::Member;
    /// A manifest of serial `serial` with node key 12 as its only member.
    pub fn signed(serial: u64, roots: &[&SigningKey], by: &SigningKey) -> (Vec<String>, Vec<u8>) {
        let node = SigningKey::from_bytes(&[12; 32]);
        let m = Manifest {
            v: 1,
            network: "trust".into(),
            sync: None,
            serial,
            root_keys: roots
                .iter()
                .map(|k| hex(k.verifying_key().as_bytes()))
                .collect(),
            nodes: vec![Member {
                key: hex(node.verifying_key().as_bytes()),
                name: "n".into(),
                tags: vec![],
                addr: vec![],
                accept_to: vec![],
            }],
        };
        (m.root_keys.clone(), m.sign(by).unwrap())
    }
    #[test]
    fn round_trip_and_damage() {
        let root = SigningKey::from_bytes(&[11; 32]);
        let other = SigningKey::from_bytes(&[13; 32]);
        let (roots, raw) = signed(3, &[&root], &root);
        let b = encode(&roots, &raw).unwrap();
        assert_eq!(decode(&b).unwrap(), (roots.clone(), raw.clone()));
        // A manifest the roots do not sign, a floor that does not match it,
        // a truncated file and unknown fields are all refused.
        let (_, foreign) = signed(3, &[&other], &other);
        assert!(decode(&encode(&roots, &foreign).unwrap()).is_err());
        let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        v["serial"] = 2.into();
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_err());
        assert!(decode(&b[..b.len() / 2]).is_err());
        v["serial"] = 3.into();
        v["extra"] = 1.into();
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_err());
        assert!(decode(&encode(&[], &raw).unwrap()).is_err());
        let d = tempfile::tempdir().unwrap();
        assert!(read(d.path()).unwrap_err().ends_with("run rtsk join"));
        std::fs::write(d.path().join(FILE), b"{").unwrap();
        assert!(read(d.path()).unwrap_err().ends_with("run rtsk join"));
        std::fs::write(d.path().join(FILE), &b).unwrap();
        assert_eq!(read(d.path()).unwrap().1, raw);
    }
}
