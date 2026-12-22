//! A received `_sub` value and the matching against it: `sub::parse` on any
//! bytes, and for a parsed list every filter must be valid, the list the
//! node would write must parse again, and matching must not panic on any
//! path. The input is the value, a zero byte, then paths (split by zero
//! bytes) to match against.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rtsk_core::sub;

fuzz_target!(|data: &[u8]| {
    let (value, paths) = data.split_at(data.iter().position(|b| *b == 0).unwrap_or(data.len()));
    let author = rtsk_fuzz::peer();
    for p in paths.split(|b| *b == 0) {
        let Ok(p) = std::str::from_utf8(p) else {
            continue;
        };
        let _ = sub::implied(rtsk_fuzz::own(), p);
        let _ = sub::matches(std::str::from_utf8(value).unwrap_or("#"), author, p);
    }
    let Ok(list) = sub::parse(value) else {
        return;
    };
    assert!(list.iter().all(|f| sub::valid(f)));
    for f in &list {
        for p in paths.split(|b| *b == 0) {
            if let Ok(p) = std::str::from_utf8(p) {
                let _ = sub::matches(f, author, p);
            }
        }
    }
    let (v, over) = sub::value(rtsk_fuzz::own(), list.clone());
    assert!(sub::parse(v.as_bytes()).is_ok());
    if !over {
        let mut want: Vec<String> = list;
        want.retain(|f| *f != format!("+/_to/{}/#", rtsk_core::id::hex(&rtsk_fuzz::own())));
        assert_eq!(sub::parse(v.as_bytes()).unwrap(), want);
    }
});
