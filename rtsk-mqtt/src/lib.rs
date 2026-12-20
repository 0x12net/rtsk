//! MQTT 5 framing and in-memory state. Transport and credentials live in the node.
mod broker;
pub mod codec;
pub use broker::*;
pub const MAX_PACKET: usize = 1048576 + 65536 + 1024;
#[cfg(test)]
mod tests {
    use crate::codec::*;
    use proptest::prelude::*;
    proptest! {
     #[test] fn fuzz(bytes in proptest::collection::vec(any::<u8>(),0..512)){
     let _=frame(&bytes);
     for h in [16,48,50,52,64,80,98,112,130,162,192,224]{let _=decode(h,&bytes);}
     let _=properties(&bytes, &[1]);
     }
    }
    #[test]
    fn publish() {
        let Packet::Publish(p) =
            decode(51, &[0, 3, 97, 47, 98, 0, 2, 7, 1, 1, 2, 0, 0, 0, 3, 99]).unwrap()
        else {
            panic!()
        };
        assert_eq!(p.props.tlv, [1, 0, 1, 1]);
        assert_eq!(p.props.ttl, Some(3));
        assert_eq!(p.value, b"c");
    }
    #[test]
    fn bad() {
        assert!(decode(48, &[0, 1, 97, 4, 1, 1, 1, 1]).is_err());
        assert!(decode(48, &[0, 1, 97, 2, 1, 2]).is_err());
        assert!(frame(&[16, 255, 255, 255, 255]).is_err());
    }
}
