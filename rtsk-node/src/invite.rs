//! Password-protected bootstrap material. Check algorithm and costs before deriving a key.
use crate::{Args, admin::SIGNED_MAX, keys};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use ed25519_dalek::SigningKey;
use rtsk_core::{
    consts::INVITE_SCRYPT,
    id::{hex, unhex},
    manifest::Manifest,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};
const MAX: usize = 256 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    v: u8,
    kdf: Kdf,
    salt: String,
    nonce: String,
    ct: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    alg: String,
    log2n: u8,
    r: u32,
    p: u32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plain {
    v: u8,
    name: String,
    root_keys: Vec<String>,
    bootstrap: Vec<SocketAddr>,
    manifest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
}
fn derive(password: &str, salt: &[u8; 16], n: u8) -> Result<(XChaCha20Poly1305, Vec<u8>), String> {
    let (_, r, p) = INVITE_SCRYPT;
    if !(12..=16).contains(&n) {
        return Err("invalid log2n".into());
    }
    let params = scrypt::Params::new(n, r, p).map_err(|e| e.to_string())?;
    let mut key = [0; 32];
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut key).map_err(|e| e.to_string())?;
    let mut ad = b"rtsk-invite-v1".to_vec();
    ad.extend([n, r as u8, p as u8]);
    Ok((XChaCha20Poly1305::new(&key.into()), ad))
}
fn encrypt(plain: &[u8], password: &str, n: u8) -> Result<Vec<u8>, String> {
    if password.chars().count() < if n < 15 { 16 } else { 8 } {
        return Err("passphrase too short".into());
    }
    let salt = keys::random()?;
    let nonce = keys::random::<24>()?;
    let (cipher, ad) = derive(password, &salt, n)?;
    let ct = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plain,
                aad: &ad,
            },
        )
        .map_err(|_| "encryption failed")?;
    let (_, r, p) = INVITE_SCRYPT;
    let b = serde_json::to_vec(&Envelope {
        v: 1,
        kdf: Kdf {
            alg: "scrypt".into(),
            log2n: n,
            r,
            p,
        },
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        ct: STANDARD.encode(ct),
    })
    .map_err(|e| e.to_string())?;
    if b.len() > MAX {
        return Err("invite too large".into());
    }
    Ok(b)
}
fn decode(s: &str) -> Result<Vec<u8>, String> {
    STANDARD.decode(s).map_err(|_| "invalid base64".into())
}
fn decrypt(b: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if b.len() > MAX {
        return Err("invite too large".into());
    }
    let e: Envelope = serde_json::from_slice(b).map_err(|_| "invalid invitation")?;
    let (_, r, p) = INVITE_SCRYPT;
    if e.v != 1 || e.kdf.alg != "scrypt" || e.kdf.r != r || e.kdf.p != p {
        return Err("unsupported invite".into());
    }
    let salt = decode(&e.salt)?.try_into().map_err(|_| "invalid salt")?;
    let nonce: [u8; 24] = decode(&e.nonce)?.try_into().map_err(|_| "invalid nonce")?;
    let ct = decode(&e.ct)?;
    let (cipher, ad) = derive(password, &salt, e.kdf.log2n)?;
    cipher
        .decrypt(&nonce.into(), Payload { msg: &ct, aad: &ad })
        .map_err(|_| "wrong password or invalid invite".into())
}
fn password() -> Result<String, String> {
    rpassword::prompt_password("Passphrase: ").map_err(|e| e.to_string())
}
fn check_bootstrap(addrs: &[SocketAddr]) -> Result<(), String> {
    if addrs.is_empty() || addrs.iter().any(|a| a.ip().is_unspecified()) {
        return Err("invalid bootstrap addresses".into());
    }
    Ok(())
}
pub fn issue(mut a: Args, dir: &Path, source: &Manifest) -> Result<(), String> {
    let name = a.req("--name")?;
    let bootstrap = a
        .many("--bootstrap")?
        .iter()
        .map(|s| s.parse().map_err(|_| "invalid address"))
        .collect::<Result<Vec<_>, _>>()?;
    check_bootstrap(&bootstrap)?;
    let out = a.path("--out", &format!("{name}.invite"))?;
    let n = a
        .opt("--log2n")?
        .map(|s| s.parse::<u8>().map_err(|_| "invalid log2n"))
        .transpose()?
        .unwrap_or(INVITE_SCRYPT.0);
    a.end()?;
    let raw = keys::limited(&dir.join("manifest.signed"), SIGNED_MAX)?;
    let m = Manifest::verify(&raw, &source.root_keys)?;
    let node = m
        .nodes
        .iter()
        .find(|x| x.name == name)
        .ok_or("name absent from signed manifest")?;
    let path = dir.join(format!("keys/{name}.key"));
    let key = if path.try_exists().map_err(|e| e.to_string())? {
        let key = keys::read(&path)?;
        (hex(key.verifying_key().as_bytes()) == node.key).then(|| hex(&key.to_bytes()))
    } else {
        None
    };
    let plain = Plain {
        v: 1,
        name,
        root_keys: m.root_keys,
        bootstrap,
        manifest: STANDARD.encode(raw),
        key,
    };
    let bytes = serde_json::to_vec(&plain).map_err(|_| "invite serialization failed")?;
    keys::create(&out, &encrypt(&bytes, &password()?, n)?)?;
    println!("{}", out.display());
    Ok(())
}
pub fn join(input: &Path, config: &Path, key: Option<PathBuf>) -> Result<(), String> {
    let bytes = keys::limited(input, MAX)?;
    let plain = decrypt(&bytes, &password()?)?;
    install(&plain, config, key)
}
fn install(bytes: &[u8], config: &Path, key: Option<PathBuf>) -> Result<(), String> {
    let p: Plain = serde_json::from_slice(bytes).map_err(|_| "invalid invite data")?;
    if p.v != 1 || p.root_keys.is_empty() || p.root_keys.len() > 8 {
        return Err("invalid invite data".into());
    }
    let mut roots = std::collections::BTreeSet::new();
    for key in &p.root_keys {
        let b = unhex::<32>(key)?;
        if !roots.insert(b)
            || !ed25519_dalek::VerifyingKey::from_bytes(&b).is_ok_and(|k| !k.is_weak())
        {
            return Err("invalid or duplicate root".into());
        }
    }
    check_bootstrap(&p.bootstrap)?;
    let raw = decode(&p.manifest)?;
    let m = Manifest::verify(&raw, &p.root_keys)?;
    let node = m
        .nodes
        .iter()
        .find(|x| x.name == p.name)
        .ok_or("name not in manifest")?;
    let trusted = crate::trust::encode(&p.root_keys, &raw)?;
    if config.try_exists().map_err(|e| e.to_string())? {
        return readmit(config, key, &p, &node.key, &trusted)
            .map(|()| println!("network {}\nname {}", m.network, node.name));
    }
    let dir = config.parent().unwrap_or(Path::new("."));
    let path = key.unwrap_or_else(|| dir.join("node.key"));
    let data = dir.join("data");
    let secret = match &p.key {
        Some(seed) => SigningKey::from_bytes(&unhex(seed)?),
        None => keys::read(&path)?,
    };
    if hex(secret.verifying_key().as_bytes()) != node.key {
        return Err("key mismatch".into());
    }
    let settings = serde_json::json!({
        "key": path,
        "data": data,
        "bootstrap": p.bootstrap
    });
    let yaml = yaml_serde::to_string(&settings).map_err(|e| e.to_string())?;
    fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    let lock = fs::File::open(&data).map_err(|e| e.to_string())?;
    lock.try_lock()
        .map_err(|e| format!("data directory lock: {e}"))?;
    let trust = data.join(crate::trust::FILE);
    let mut paths = std::collections::BTreeSet::new();
    for file in [config, &path, &trust] {
        let file = std::path::absolute(file).map_err(|e| e.to_string())?;
        let parent = file
            .parent()
            .ok_or("missing parent")?
            .canonicalize()
            .map_err(|e| e.to_string())?;
        if !paths.insert(parent.join(file.file_name().ok_or("missing filename")?)) || file.is_dir()
        {
            return Err("conflicting output paths".into());
        }
    }
    if p.key.is_some() {
        let seed = format!("{}\n", hex(&secret.to_bytes()));
        publish(&path, seed.as_bytes(), true)?;
    }
    publish(&trust, &trusted, true)?;
    publish(config, yaml.as_bytes(), false)?;
    println!("network {}\nname {}", m.network, node.name);
    Ok(())
}

/// Join again with an existing config, as after a removal: the key the
/// config names must be the invite's, and the trust file in its data
/// directory is replaced from the invite whatever it held (the operator's
/// explicit action: no rollback floor applies). The config, key, snapshot
/// and seq file stay. The node must be stopped (the data directory lock).
fn readmit(
    config: &Path,
    key: Option<PathBuf>,
    p: &Plain,
    member: &str,
    trusted: &[u8],
) -> Result<(), String> {
    let c = crate::config::load(config)?;
    let same = |k: &Path| fs::canonicalize(k).ok() == fs::canonicalize(&c.key).ok();
    if key.is_some_and(|k| !same(&k)) {
        return Err(format!("existing config uses key {}", c.key.display()));
    }
    let secret = keys::read(&c.key)?;
    if hex(secret.verifying_key().as_bytes()) != member
        || (p.key.as_ref()).is_some_and(|k| unhex::<32>(k) != Ok(secret.to_bytes()))
    {
        return Err("key mismatch".into());
    }
    fs::create_dir_all(&c.data).map_err(|e| e.to_string())?;
    let lock = fs::File::open(&c.data).map_err(|e| e.to_string())?;
    lock.try_lock()
        .map_err(|e| format!("data directory lock: {e}"))?;
    let trust = c.data.join(crate::trust::FILE);
    let temp = c
        .data
        .join(format!(".join-{}", hex(&keys::random::<16>()?)));
    keys::create(&temp, trusted)?;
    if let Err(e) = fs::rename(&temp, &trust) {
        let _ = fs::remove_file(&temp);
        return Err(format!("{}: {e}", trust.display()));
    }
    fs::File::open(&c.data)
        .and_then(|d| d.sync_all())
        .map_err(|e| e.to_string())
}

// The config is the commit point. An interrupted join may leave only a
// complete key or trust file, which a matching retry can safely reuse.
fn publish(path: &Path, bytes: &[u8], resume: bool) -> Result<(), String> {
    let dir = std::path::absolute(path).map_err(|e| e.to_string())?;
    let parent = dir.parent().ok_or("missing parent")?;
    if resume && path.try_exists().map_err(|e| e.to_string())? {
        if !path
            .symlink_metadata()
            .map_err(|e| e.to_string())?
            .is_file()
            || keys::limited(path, bytes.len())? != bytes
        {
            return Err(format!("{}: different existing file", path.display()));
        }
    } else {
        let temp = parent.join(format!(".join-{}", hex(&keys::random::<16>()?)));
        keys::create(&temp, bytes)?;
        let result = fs::hard_link(&temp, path);
        fs::remove_file(&temp).map_err(|e| e.to_string())?;
        result.map_err(|e| format!("{}: {e}", path.display()))?;
    }
    fs::File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_only_reuses_identical_join_files() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("key");
        publish(&p, b"original", true).unwrap();
        publish(&p, b"original", true).unwrap();
        assert!(publish(&p, b"other", true).is_err());
        assert!(publish(&p, b"original", false).is_err());
        assert_eq!(fs::read(&p).unwrap(), b"original");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }
    #[test]
    fn resume_join_after_key_or_trust_file() {
        let root = SigningKey::from_bytes(&[11; 32]);
        let node = SigningKey::from_bytes(&[12; 32]);
        let m: Manifest = serde_json::from_value(serde_json::json!({
            "v":1, "network":"demo", "serial":1,
            "root_keys":[hex(root.verifying_key().as_bytes())],
            "nodes":[{"key":hex(node.verifying_key().as_bytes()),"name":"sensor"}]
        }))
        .unwrap();
        let raw = m.sign(&root).unwrap();
        let plain = serde_json::to_vec(&Plain {
            v: 1,
            name: "sensor".into(),
            root_keys: m.root_keys,
            bootstrap: vec!["127.0.0.1:7400".parse().unwrap()],
            manifest: STANDARD.encode(&raw),
            key: Some(hex(&node.to_bytes())),
        })
        .unwrap();
        for after_manifest in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("rtsk.yaml");
            let data = dir.path().join("data");
            let key = dir.path().join("node.key");
            keys::save(&key, &node).unwrap();
            let trusted =
                crate::trust::encode(&[hex(root.verifying_key().as_bytes())], &raw).unwrap();
            if after_manifest {
                fs::create_dir(&data).unwrap();
                keys::create(&data.join(crate::trust::FILE), &trusted).unwrap();
            }
            install(&plain, &config, None).unwrap();
            assert_eq!(keys::read(&key).unwrap(), node);
            // Join writes the trust file from the invite's roots and manifest.
            assert_eq!(fs::read(data.join(crate::trust::FILE)).unwrap(), trusted);
            assert_eq!(crate::trust::read(&data).unwrap().1, raw);
            assert!(crate::config::load(&config).is_ok());
            // Joining again keeps the config and rewrites the same trust.
            install(&plain, &config, None).unwrap();
            assert_eq!(fs::read(data.join(crate::trust::FILE)).unwrap(), trusted);
        }
    }
    /// Readmission: with the config in place a new invite for the same key
    /// replaces the trust file, whatever serial it held, and keeps the
    /// config; an invite for another key changes nothing.
    #[test]
    fn join_again_replaces_trust_and_keeps_config() {
        let root = SigningKey::from_bytes(&[11; 32]);
        let invite = |serial: u64, node: &SigningKey, seed: bool| {
            let m: Manifest = serde_json::from_value(serde_json::json!({
                "v":1, "network":"demo", "serial":serial,
                "root_keys":[hex(root.verifying_key().as_bytes())],
                "nodes":[{"key":hex(node.verifying_key().as_bytes()),"name":"sensor"}]
            }))
            .unwrap();
            let raw = m.sign(&root).unwrap();
            let plain = serde_json::to_vec(&Plain {
                v: 1,
                name: "sensor".into(),
                root_keys: m.root_keys.clone(),
                bootstrap: vec!["127.0.0.1:7400".parse().unwrap()],
                manifest: STANDARD.encode(&raw),
                key: seed.then(|| hex(&node.to_bytes())),
            })
            .unwrap();
            (plain, crate::trust::encode(&m.root_keys, &raw).unwrap())
        };
        let node = SigningKey::from_bytes(&[12; 32]);
        let other = SigningKey::from_bytes(&[13; 32]);
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("rtsk.yaml");
        let data = dir.path().join("data");
        let trust = || fs::read(data.join(crate::trust::FILE)).unwrap();
        install(&invite(5, &node, true).0, &config, None).unwrap();
        // Local settings the operator added, and node state.
        let mut yaml = fs::read_to_string(&config).unwrap();
        yaml.push_str("snapshot_period: 10m\n");
        fs::write(&config, &yaml).unwrap();
        fs::write(data.join("seq"), b"1024\n").unwrap();
        for serial in [7, 2] {
            let (plain, trusted) = invite(serial, &node, serial == 7);
            install(&plain, &config, None).unwrap();
            assert_eq!(trust(), trusted);
        }
        assert_eq!(fs::read_to_string(&config).unwrap(), yaml);
        assert_eq!(fs::read(data.join("seq")).unwrap(), b"1024\n");
        let before = trust();
        for (plain, key) in [
            (invite(9, &other, false).0, None),
            (invite(9, &other, true).0, None),
            (invite(9, &node, false).0, Some(dir.path().join("x.key"))),
        ] {
            assert!(install(&plain, &config, key).is_err());
        }
        assert_eq!(trust(), before);
        let names: Vec<_> = fs::read_dir(&data)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
    }
    #[test]
    fn roundtrip() {
        let b = encrypt(b"abc", "1234567812345678", 12).unwrap();
        assert_eq!(decrypt(&b, "1234567812345678").unwrap(), b"abc");
        assert!(decrypt(&b, "wrong").is_err());
        assert!(encrypt(b"abc", "12345678", 14).is_err());
        let mut e: Envelope = serde_json::from_slice(&b).unwrap();
        e.kdf.r = 1000;
        assert!(decrypt(&serde_json::to_vec(&e).unwrap(), "1234567812345678").is_err());
    }
    proptest::proptest! {#[test]fn arbitrary(b in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096)){let _=decrypt(&b,"pw");let _=serde_json::from_slice::<Plain>(&b);}}
}
