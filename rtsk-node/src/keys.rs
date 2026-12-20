//! Private seed files, created exclusively and synced before use.
use ed25519_dalek::SigningKey;
use rtsk_core::id::{hex, unhex};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

#[test]
fn private_exclusive() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("a");
    let k = generate(&p).unwrap();
    assert!(generate(&p).is_err());
    assert_eq!(read(&p).unwrap(), k);
    assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
}
pub fn limited(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let mut bytes = vec![];
    fs::File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > max {
        return Err(format!("{}: file too large", path.display()));
    }
    Ok(bytes)
}
pub fn create(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(())
}
pub fn save(path: &Path, key: &SigningKey) -> Result<(), String> {
    create(path, format!("{}\n", hex(&key.to_bytes())).as_bytes())
}
pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}
pub fn generate(path: &Path) -> Result<SigningKey, String> {
    let k = SigningKey::from_bytes(&random()?);
    save(path, &k)?;
    Ok(k)
}
pub fn read(path: &Path) -> Result<SigningKey, String> {
    let b = limited(path, 66)?;
    if fs::metadata(path)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o077
        != 0
    {
        eprintln!("warning: {} permissions wider than 0600", path.display())
    }
    let seed = std::str::from_utf8(&b)
        .ok()
        .and_then(|s| unhex(s.trim_end_matches(['\r', '\n'])).ok())
        .ok_or_else(|| format!("{}: invalid key", path.display()))?;
    Ok(SigningKey::from_bytes(&seed))
}
