//! Local offline manifest editor and signer.
use crate::{Args, invite, keys};
use rtsk_core::{
    consts::MANIFEST_MAX,
    id::{hex, unhex},
    manifest::{Manifest, Member, Rule, valid_name},
};
use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const USAGE: &str =
    "usage: rtsk admin init|add-root|remove-root|add-node|remove-node|accept-to|sign|invite";
pub const SIGNED_MAX: usize = MANIFEST_MAX + 256;
fn atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension(format!("tmp-{}", hex(&keys::random::<8>()?)));
    keys::create(&temp, bytes)?;
    fs::rename(&temp, path).map_err(|e| e.to_string())
}
fn mkdir(p: &Path) -> Result<(), String> {
    fs::create_dir_all(p).map_err(|e| e.to_string())
}
fn add_root(dir: &Path, m: &mut Manifest) -> Result<(), String> {
    if m.root_keys.len() >= 8 {
        return Err("too many root keys".into());
    }
    for i in 1.. {
        let path = dir.join(format!("root-{i}.key"));
        if !path.try_exists().map_err(|e| e.to_string())? {
            m.root_keys
                .push(hex(keys::generate(&path)?.verifying_key().as_bytes()));
            break;
        }
    }
    Ok(())
}
fn save(file: &Path, m: &Manifest) -> Result<(), String> {
    atomic(
        file,
        yaml_serde::to_string(m)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )
}
pub fn execute(mut a: Args) -> Result<(), String> {
    let dir = a.path("--dir", "rtsk-admin")?;
    let file = dir.join("manifest.yaml");
    let signed = dir.join("manifest.signed");
    let cmd = a.take()?;
    if cmd == "init" {
        let network = a.req("--network")?;
        a.end()?;
        if !valid_name(&network) || file.exists() || dir.join("root-1.key").exists() {
            return Err("invalid network name or existing admin directory".into());
        }
        mkdir(&dir.join("keys"))?;
        let mut m = Manifest {
            v: 1,
            network,
            serial: 0,
            sync: None,
            root_keys: vec![],
            nodes: vec![],
        };
        add_root(&dir, &mut m)?;
        return save(&file, &m);
    }
    let mut m: Manifest = yaml_serde::from_slice(&keys::limited(&file, 1024 * 1024)?)
        .map_err(|e| format!("manifest.yaml: {e}"))?;
    match cmd.as_str() {
        "add-root" => {
            a.end()?;
            add_root(&dir, &mut m)?
        }
        "remove-root" => {
            let pk = a.take()?;
            a.end()?;
            if m.root_keys.len() <= 1 || !m.root_keys.contains(&pk) {
                return Err("unknown or last root key".into());
            }
            m.root_keys.retain(|k| *k != pk);
        }
        "add-node" => {
            let name = a.req("--name")?;
            let pk = a.opt("--pubkey")?;
            let generate = a.flag("--generate-key");
            let tags = a.many("--tag")?;
            let addr = a
                .many("--addr")?
                .iter()
                .map(|s| s.parse().map_err(|_| "invalid --addr"))
                .collect::<Result<Vec<std::net::SocketAddr>, _>>()?;
            a.end()?;
            if !valid_name(&name)
                || m.nodes.iter().any(|n| n.name == name)
                || m.nodes.len() >= 250
                || tags.len() > 32
                || tags.iter().any(|s| !valid_name(s))
                || addr.len() > 8
                || addr.iter().any(|a| a.ip().is_unspecified())
            {
                return Err("invalid or duplicate node".into());
            }
            let key = match (pk, generate) {
                (Some(s), false) => hex(&unhex::<32>(&s)?),
                (None, true) => hex(keys::generate(&dir.join(format!("keys/{name}.key")))?
                    .verifying_key()
                    .as_bytes()),
                _ => return Err("expected --pubkey or --generate-key".into()),
            };
            if m.root_keys.contains(&key) || m.nodes.iter().any(|n| n.key == key) {
                return Err("duplicate public key".into());
            }
            m.nodes.push(Member {
                name,
                key,
                addr,
                tags,
                accept_to: vec![],
            });
        }
        "remove-node" => {
            let name = a.take()?;
            a.end()?;
            let index = m
                .nodes
                .iter()
                .position(|n| n.name == name)
                .ok_or("unknown node")?;
            let removed = m.nodes.remove(index);
            let id = hex(&rtsk_core::id::id(&unhex(&removed.key)?));
            for n in &mut m.nodes {
                for rule in &mut n.accept_to {
                    rule.from.retain(|s| *s != name && *s != id)
                }
                n.accept_to.retain(|r| !r.from.is_empty());
            }
        }
        "accept-to" => {
            let name = a.take()?;
            let n = m
                .nodes
                .iter_mut()
                .find(|n| n.name == name)
                .ok_or("unknown node")?;
            if a.flag("--clear") {
                n.accept_to.clear()
            } else {
                let from = a.many("--from")?;
                let paths = a.many("--paths")?;
                if from.is_empty() || paths.is_empty() {
                    return Err("missing selectors or paths".into());
                }
                n.accept_to.push(Rule { from, paths });
            }
            a.end()?;
            m.serial = 1;
            m.validate()?;
            m.serial = 0;
        }
        "sign" => {
            let explicit = a.opt("--root")?;
            a.end()?;
            let key = if let Some(p) = explicit {
                keys::read(Path::new(&p))?
            } else {
                default_signer(&dir, &m)?
            };
            let previous = if signed.exists() {
                let b = keys::limited(&signed, SIGNED_MAX)?;
                let r = rtsk_core::record::Record::parse(&b)
                    .map_err(|_| "invalid previous manifest")?;
                r.seq
            } else {
                0
            };
            m.serial = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs()
                .max(previous.checked_add(1).ok_or("serial overflow")?);
            atomic(&signed, &m.sign(&key)?)?;
            println!("{} {}", m.network, m.serial);
            return Ok(());
        }
        "invite" => return invite::issue(a, &dir, &m),
        _ => return Err(USAGE.into()),
    }
    save(&file, &m)
}

fn default_signer(dir: &Path, m: &Manifest) -> Result<ed25519_dalek::SigningKey, String> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if let Some(number) = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("root-"))
            .and_then(|s| s.strip_suffix(".key"))
            .and_then(|s| s.parse::<usize>().ok())
        {
            paths.push((number, path));
        }
    }
    paths.sort();
    for (_, p) in paths {
        let k = keys::read(&p)?;
        if m.root_keys.contains(&hex(k.verifying_key().as_bytes())) {
            return Ok(k);
        }
    }
    Err("no matching root key, specify --root".into())
}

#[test]
fn default_signer_after_rotation() {
    let tmp = tempfile::tempdir().unwrap();
    let k = keys::generate(&tmp.path().join("root-2.key")).unwrap();
    let m = Manifest {
        v: 1,
        network: "a".into(),
        root_keys: vec![hex(k.verifying_key().as_bytes())],
        serial: 1,
        sync: None,
        nodes: vec![],
    };
    assert_eq!(default_signer(tmp.path(), &m).unwrap(), k);
}
