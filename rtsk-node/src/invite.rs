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
        "root_keys": m.root_keys,
        "bootstrap": p.bootstrap
    });
    let yaml = yaml_serde::to_string(&settings).map_err(|e| e.to_string())?;
    if config.try_exists().map_err(|e| e.to_string())?
        || data
            .join("manifest")
            .try_exists()
            .map_err(|e| e.to_string())?
    {
        return Err("existing config or manifest".into());
    }
    fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    let mut paths = std::collections::BTreeSet::new();
    for file in [config, &path, &data.join("manifest")] {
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
        keys::save(&path, &secret)?
    }
    keys::create(&data.join("manifest"), &raw)?;
    keys::create(config, yaml.as_bytes())?;
    println!("network {}\nname {}", m.network, node.name);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
