//! `Record::parse` on any bytes; a parsed record must keep its bytes and
//! its slices in bounds, and the checks that follow a parse must not panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rtsk_core::{manifest::Manifest, record::*};

fuzz_target!(|data: &[u8]| {
    let Ok(r) = Record::parse(data) else {
        return;
    };
    assert_eq!(&r.raw[..], data);
    assert!(r.value().len() <= data.len() && r.props().len() <= data.len());
    check_props(r.props()).expect("parse checked the properties");
    let _ = target(&r.path);
    let _ = r.verify(rtsk_fuzz::key(3).verifying_key().as_bytes());
    let _ = Manifest::check(&r, &rtsk_fuzz::roots());
});
