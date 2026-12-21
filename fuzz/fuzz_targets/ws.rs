//! WebSocket: the handshake request, then client frames; the MQTT bytes of
//! binary frames go on to the MQTT framing as on a connection.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rtsk_fuzz::ws::*;

fuzz_target!(|data: &[u8]| {
    let mut buf = data;
    if let Handshake::Accept { used, .. } = handshake(buf) {
        assert!(used <= buf.len());
        buf = &buf[used..];
    }
    let mut d = Decoder::default();
    let mut mqtt = vec![];
    while let Ok(Some((frame, used))) = d.decode(buf, MAX_FRAME_BEFORE_CONNECT) {
        assert!(used > 0 && used <= buf.len());
        buf = &buf[used..];
        match frame {
            Frame::Data(b) => mqtt.extend(b),
            Frame::Close(_) => break,
            _ => {}
        }
    }
    if let Ok(Some((start, end))) = rtsk_mqtt::codec::frame(&mqtt) {
        let _ = rtsk_mqtt::codec::decode(mqtt[0], &mqtt[start..end]);
    }
});
