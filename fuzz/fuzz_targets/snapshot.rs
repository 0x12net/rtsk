//! The snapshot decoder on any bytes with a matching checksum appended, so
//! the fuzzer explores the body behind the checksum. A snapshot that loads
//! must encode to bytes that load to the same base.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sealed = [data, blake3::hash(data).as_bytes()].concat();
    let Ok(d) = rtsk_fuzz::db().restore(&sealed) else {
        return;
    };
    let again = d.snapshot();
    let d2 = rtsk_fuzz::db()
        .restore(&again)
        .expect("an encoded snapshot loads");
    assert_eq!(d2.snapshot(), again);
});
