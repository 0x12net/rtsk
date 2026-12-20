pub type Id = [u8; 16];
pub fn hash(b: &[u8]) -> Id {
    blake3::hash(b).as_bytes()[..16].try_into().unwrap()
}
pub fn id(key: &[u8; 32]) -> Id {
    hash(key)
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn unhex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
    {
        return Err(format!("expected {} lowercase hex digits", 2 * N));
    }
    Ok(std::array::from_fn(|i| {
        u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()
    }))
}
#[test]
fn text() {
    assert_eq!(unhex(&hex(&id(&[3; 32]))).unwrap(), id(&[3; 32]));
    assert!(unhex::<1>("\u{e9}").is_err());
}
