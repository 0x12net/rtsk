//! The manifest: any bytes as a signed manifest record, and as the JSON of
//! a manifest. JSON that validates is signed by the fixture root (added to
//! the root keys) and must verify, load into a base and answer rule checks.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rtsk_core::{
    db::Db,
    id::hex,
    manifest::{Manifest, accepts},
    record::target,
};

fuzz_target!(|data: &[u8]| {
    let roots = rtsk_fuzz::roots();
    let _ = Manifest::verify(data, &roots);
    let Ok(mut m) = serde_json::from_slice::<Manifest>(data) else {
        return;
    };
    if m.validate().is_err() {
        return;
    }
    if !m.root_keys.contains(&roots[0]) {
        m.root_keys.push(roots[0].clone());
        if m.validate().is_err() {
            return;
        }
    }
    m.serial = m.serial.max(1);
    let Ok(signed) = m.sign(&rtsk_fuzz::key(2)) else {
        return;
    };
    let back = Manifest::verify(&signed, &roots).expect("a signed valid manifest verifies");
    assert_eq!(back.nodes.len(), m.nodes.len());
    let members = back.nodes.iter().map(|n| (n.id(), n.clone())).collect();
    for n in &back.nodes {
        let _ = Db::new(n.id(), &signed, &roots).expect("a verified manifest loads");
        for rule in &n.accept_to {
            for p in &rule.paths {
                let path = format!("_to/{}/{p}", hex(&n.id()));
                for s in &back.nodes {
                    let _ = n.allows(s, &path);
                    let _ = accepts(&members, s.id(), &path);
                }
                let _ = target(&path);
            }
        }
    }
});
