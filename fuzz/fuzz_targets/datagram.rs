//! Datagrams from a member into `Node::udp` past the MAC: the harness
//! opens a session with the node as the peer (INIT, CONF), then sends the
//! fuzz datagrams under its key, so the fuzzer reaches the body parsers,
//! the handshake and the protocol state behind them.
//!
//! The input is a run of datagrams, each `kind, control, length (u16),
//! body`; the harness adds the header and the MAC (`Sealer::datagram`).
//! Control bit 2 runs a timer tick first, bit 3 sends from another address;
//! the other bits are the sealer's. Commands the node emits are dropped.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut n = rtsk_fuzz::node();
    let mut seal = rtsk_fuzz::Sealer::default();
    let mut t = 130_000;
    for d in seal.handshake() {
        n.udp(rtsk_fuzz::ms(t), rtsk_fuzz::addr(3), &d);
    }
    n.out.clear();
    let mut rest = data;
    while rest.len() >= 4 {
        let (kind, control) = (rest[0], rest[1]);
        let len = (u16::from_be_bytes([rest[2], rest[3]]) as usize).min(rest.len() - 4);
        let body = &rest[4..4 + len];
        rest = &rest[4 + len..];
        t += 50;
        if control & 4 != 0 {
            t += 1000;
            n.tick(rtsk_fuzz::ms(t));
        }
        let b = seal.datagram(kind, control, body);
        let from = rtsk_fuzz::addr(if control & 8 != 0 { 9 } else { 3 });
        n.udp(rtsk_fuzz::ms(t), from, &b);
        n.out.clear();
    }
});
