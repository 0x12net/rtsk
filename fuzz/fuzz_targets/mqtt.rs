//! The MQTT 5 codec on a client byte stream: framing, then every packet
//! decoded. The stored properties of a decoded PUBLISH must encode again
//! unless they overflowed the stored limit.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rtsk_mqtt::codec::*;

fn props(p: &Publish) {
    let _ = p.check_payload();
    let _ = rtsk_mqtt::valid(&p.topic);
    if p.props.tlv.len() <= 1024 {
        outgoing(&p.props.tlv).expect("decoded properties encode again");
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = outgoing(data);
    let mut buf = data;
    while let Ok(Some((start, end))) = frame(buf) {
        match decode(buf[0], &buf[start..end]) {
            Ok(Packet::Publish(p)) => props(&p),
            Ok(Packet::Connect(c)) => {
                if let Some(w) = &c.will {
                    props(w)
                }
            }
            Ok(Packet::Subscribe(_, _, list)) => {
                for (f, _) in list {
                    let _ = rtsk_mqtt::valid(&f);
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
        buf = &buf[end..];
    }
});
