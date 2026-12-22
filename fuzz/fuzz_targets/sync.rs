//! SYNC frames from a member: every op's body parser, then the node's sync
//! handling behind it. The input is a run of chunks `length (u16), bytes`;
//! the harness puts a fresh msg_id before the bytes (query, op and fields
//! are the fuzz input) and seals the datagram under the session key. Each
//! frame is opened with `wire` directly (a parsed frame must encode and
//! parse again to the same message) and then sent to the node, whose
//! replies are dropped. Chunk length bit 15 runs a timer tick first.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rtsk_core::{
    session,
    wire::{self, Msg},
};

fuzz_target!(|data: &[u8]| {
    let mut n = rtsk_fuzz::node();
    let mut seal = rtsk_fuzz::Sealer::default();
    let mut t = 130_000;
    for d in seal.handshake() {
        n.udp(rtsk_fuzz::ms(t), rtsk_fuzz::addr(3), &d);
    }
    n.out.clear();
    let tag = session::tag(
        &[5; 16],
        &session::responder_nonce(&rtsk_fuzz::SEED, &rtsk_fuzz::peer(), &[5; 16], 0),
    );
    let key = seal.session_key();
    let mut rest = data;
    let mut id = 0u32;
    while rest.len() >= 2 {
        let word = u16::from_be_bytes([rest[0], rest[1]]);
        let len = (word as usize & 0x7fff).min(rest.len() - 2);
        let fuzz = &rest[2..2 + len];
        rest = &rest[2 + len..];
        t += 50;
        if word & 0x8000 != 0 {
            t += 1000;
            n.tick(rtsk_fuzz::ms(t));
        }
        id += 1;
        let mut body = id.to_be_bytes().to_vec();
        body.extend(fuzz);
        let b = seal.datagram(wire::SYNC, 0, &body);
        if let Ok(h) = Msg::head(&b, rtsk_core::consts::MTU_MAX) {
            if let Ok(m) = Msg::open(&b, &h, Some(&key)) {
                let e = m.encode(h.sender, tag, h.counter, &key);
                let h2 =
                    Msg::head(&e, rtsk_core::consts::MTU_MAX).expect("an encoded frame has a head");
                let m2 = Msg::open(&e, &h2, Some(&key)).expect("an encoded frame opens");
                assert_eq!(m, m2);
            }
        }
        n.udp(rtsk_fuzz::ms(t), rtsk_fuzz::addr(3), &b);
        n.out.clear();
    }
});
