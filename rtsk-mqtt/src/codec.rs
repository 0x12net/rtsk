//! Bounds checked MQTT 5 client decoder and server packet constructors.
use crate::MAX_PACKET;
type Result<T> = std::result::Result<T, u8>;
#[derive(Default, Debug)]
pub struct Props {
    pub tlv: Vec<u8>,
    pub utf8: bool,
    pub omit_problems: bool,
    pub ttl: Option<u32>,
    pub expiry: Option<u32>,
    pub max: Option<u32>,
    pub receive: Option<u16>,
    pub aliases: u16,
    pub alias: Option<u16>,
    pub sub: Option<u32>,
    pub delay: u32,
}
pub struct Connect {
    pub clean: bool,
    pub id: String,
    pub user: String,
    pub password: Option<Vec<u8>>,
    pub keep: u16,
    pub props: Props,
    pub will: Option<Publish>,
}
pub struct Publish {
    pub flags: u8,
    pub topic: String,
    pub id: u16,
    pub props: Props,
    pub value: Vec<u8>,
}
impl Publish {
    pub fn check_payload(&self) -> Result<()> {
        if self.props.utf8 && std::str::from_utf8(&self.value).is_err() {
            return Err(0x99);
        }
        Ok(())
    }
}
pub enum Packet {
    Legacy,
    Connect(Box<Connect>),
    Publish(Publish),
    Ack(u8, u16),
    Subscribe(u16, Option<u32>, Vec<(String, u8)>),
    Unsubscribe(u16, Vec<String>),
    Ping,
    Disconnect(u8, Option<u32>),
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or(0x81)?;
        self.0 = b;
        Ok(a)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn word(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn id(&mut self) -> Result<u16> {
        nonzero(self.word()?)
    }
    fn long(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.word()?;
        self.take(n as usize)
    }
    fn text(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.bytes()?)
            .ok()
            .filter(|s| !s.contains('\0'))
            .ok_or(0x81)
    }
    fn var(&mut self) -> Result<usize> {
        let mut v = 0;
        for i in 0..4 {
            let b = self.byte()?;
            v |= usize::from(b & 127) << (i * 7);
            if b < 128 {
                return if i > 0 && b == 0 { Err(0x81) } else { Ok(v) };
            }
        }
        Err(0x81)
    }
    fn props(&mut self, allowed: &[u8]) -> Result<Props> {
        let n = self.var()?;
        properties(self.take(n)?, allowed)
    }
}
fn nonzero<T: Default + PartialEq>(v: T) -> Result<T> {
    if v == T::default() { Err(0x82) } else { Ok(v) }
}
pub fn frame(buf: &[u8]) -> Result<Option<(usize, usize)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let mut r = Reader(&buf[1..]);
    let size = match r.var() {
        Ok(n) => n,
        Err(_) if buf.len() < 5 && buf.last().unwrap() >= &128 => return Ok(None),
        _ => return Err(0x81),
    };
    let offset = buf.len() - r.0.len();
    if offset + size > MAX_PACKET {
        return Err(0x95);
    }
    Ok((r.0.len() >= size).then_some((offset, offset + size)))
}
const PUBLISH: &[u8] = &[1, 2, 3, 8, 9, 38, 35];
pub(crate) fn properties(bytes: &[u8], allowed: &[u8]) -> Result<Props> {
    let mut r = Reader(bytes);
    let mut p = Props::default();
    let mut seen = 0u64;
    while !r.0.is_empty() {
        let k = r.byte()?;
        if k > 39 || !allowed.contains(&k) || k != 38 && seen & (1 << k) != 0 {
            return Err(0x82);
        }
        seen |= 1 << k;
        let raw = r.0;
        let ty = match k {
            1 | 23 | 25 => {
                let value = r.byte()?;
                if value > 1 {
                    return Err(0x81);
                }
                if k == 1 {
                    p.utf8 = value == 1;
                } else if k == 23 {
                    p.omit_problems = value == 0;
                }
                u8::from(k == 1)
            }
            2 => {
                p.ttl = Some(r.long()?);
                0
            }
            3 => {
                r.text()?;
                2
            }
            8 => {
                let s = r.text()?;
                if s.is_empty() || s.contains(['#', '+']) {
                    return Err(0x82);
                }
                3
            }
            9 => {
                r.bytes()?;
                4
            }
            38 => {
                r.text()?;
                r.text()?;
                5
            }
            11 => {
                p.sub = Some(nonzero(r.var()? as u32)?);
                0
            }
            17 => {
                p.expiry = Some(r.long()?);
                0
            }
            24 => {
                p.delay = r.long()?;
                0
            }
            33 => {
                p.receive = Some(r.id()?);
                0
            }
            34 => {
                p.aliases = r.word()?;
                0
            }
            35 => {
                p.alias = Some(r.id().map_err(|_| 0x94)?);
                0
            }
            39 => {
                p.max = Some(nonzero(r.long()?)?);
                0
            }
            31 => {
                r.text()?;
                0
            }
            21 | 22 => return Err(0x8c),
            _ => return Err(0x82),
        };
        if ty != 0 && p.tlv.len() <= 1024 {
            let v = &raw[if (2..=4).contains(&ty) { 2 } else { 0 }..raw.len() - r.0.len()];
            if v.len() > 1024 {
                p.tlv.resize(1025, 0)
            } else {
                p.tlv.push(ty);
                field(&mut p.tlv, v)
            }
        }
    }
    Ok(p)
}
pub fn decode(h: u8, b: &[u8]) -> Result<Packet> {
    if b.len() > MAX_PACKET {
        return Err(0x95);
    }
    let mut r = Reader(b);
    let packet = match h {
        16 => {
            if r.text()? != "MQTT" {
                return Err(0x81);
            }
            match r.byte()? {
                4 => return Ok(Packet::Legacy),
                5 => (),
                _ => return Err(0x84),
            }
            let f = r.byte()?;
            if f & 1 != 0 || f & 4 == 0 && f & 56 != 0 || f & 24 == 24 {
                return Err(0x81);
            }
            let keep = r.word()?;
            let props = r.props(&[17, 33, 39, 34, 25, 23, 38, 21, 22])?;
            let id = r.text()?.into();
            let will = if f & 4 != 0 {
                let publication = Publish {
                    flags: (f >> 2) & 6 | (f >> 5) & 1,
                    id: 0,
                    props: r.props(&[24, 1, 2, 3, 8, 9, 38])?,
                    topic: r.text()?.into(),
                    value: r.bytes()?.into(),
                };
                publication.check_payload()?;
                Some(publication)
            } else {
                None
            };
            let user = if f & 128 != 0 {
                r.text()?.into()
            } else {
                String::new()
            };
            let password = if f & 64 != 0 {
                Some(r.bytes()?.into())
            } else {
                None
            };
            Packet::Connect(Box::new(Connect {
                clean: f & 2 != 0,
                id,
                user,
                password,
                keep,
                props,
                will,
            }))
        }
        48..=63 => {
            if h & 6 == 6 || h & 6 == 0 && h & 8 != 0 {
                return Err(0x81);
            }
            let topic = r.text()?.into();
            let id = if h & 6 == 0 { 0 } else { r.id()? };
            let props = r.props(PUBLISH)?;
            return Ok(Packet::Publish(Publish {
                topic,
                id,
                flags: h & 15,
                props,
                value: r.0.into(),
            }));
        }
        64 | 80 | 98 | 112 => {
            let id = r.id()?;
            if !r.0.is_empty() {
                let reason = r.byte()?;
                if !(if h >= 98 {
                    [0, 146].contains(&reason)
                } else {
                    [0, 16, 128, 131, 135, 144, 145, 151, 153].contains(&reason)
                }) {
                    return Err(0x81);
                }
            }
            if !r.0.is_empty() {
                r.props(&[31, 38])?;
            }
            Packet::Ack(h, id)
        }
        130 => {
            let id = r.id()?;
            let sub = r.props(&[11, 38])?.sub;
            let mut list = vec![];
            loop {
                let topic = r.text()?;
                let flags = r.byte()?;
                if flags >= 48 || flags & 3 == 3 {
                    return Err(0x81);
                }
                if list.len() >= 16384 {
                    return Err(0x97);
                }
                list.push((topic.into(), flags));
                if r.0.is_empty() {
                    break;
                }
            }
            Packet::Subscribe(id, sub, list)
        }
        162 => {
            let id = r.id()?;
            r.props(&[38])?;
            let mut list = vec![];
            loop {
                if list.len() >= 16384 {
                    return Err(0x97);
                }
                list.push(r.text()?.into());
                if r.0.is_empty() {
                    break;
                }
            }
            Packet::Unsubscribe(id, list)
        }
        192 => Packet::Ping,
        224 => {
            let reason = if r.0.is_empty() { 0 } else { r.byte()? };
            // DISCONNECT reason codes valid in the client-to-server direction.
            if !matches!(reason,0|4|0x80..=0x83|0x90|0x93..=0x99) {
                return Err(0x81);
            }
            let expiry = if r.0.is_empty() {
                None
            } else {
                r.props(&[17, 31, 38])?.expiry
            };
            Packet::Disconnect(reason, expiry)
        }
        _ => return Err(0x82),
    };
    if r.0.is_empty() {
        Ok(packet)
    } else {
        Err(0x81)
    }
}
pub fn var(out: &mut Vec<u8>, mut n: usize) {
    loop {
        let b = (n & 127) as u8;
        n >>= 7;
        out.push(if n > 0 { b | 128 } else { b });
        if n == 0 {
            break;
        }
    }
}
pub fn field(out: &mut Vec<u8>, v: &[u8]) {
    out.extend((v.len() as u16).to_be_bytes());
    out.extend(v)
}
pub fn packet(h: u8, b: &[u8]) -> Vec<u8> {
    let mut out = vec![h];
    var(&mut out, b.len());
    out.extend(b);
    out
}
pub fn connack(code: u8, present: bool, assigned: Option<&str>) -> Vec<u8> {
    let mut props = vec![];
    if code == 0 {
        props.extend([33, 1, 0, 34, 0, 32, 42, 0, 40, 1, 41, 1, 39]);
        props.extend((MAX_PACKET as u32).to_be_bytes());
        if let Some(id) = assigned {
            props.push(18);
            field(&mut props, id.as_bytes())
        }
    }
    let mut b = vec![present as u8, code];
    var(&mut b, props.len());
    b.extend(props);
    packet(32, &b)
}
pub fn ack(h: u8, id: u16, codes: &[u8]) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    if matches!(h, 144 | 176) {
        b.push(0)
    }
    b.extend(codes);
    packet(h, &b)
}
pub fn outgoing(mut tlv: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![];
    while !tlv.is_empty() {
        let mut r = Reader(tlv);
        let ty = r.byte()?;
        let v = r.bytes()?;
        tlv = r.0;
        match ty {
            1 if v.len() == 1 && v[0] < 2 => out.extend([1, v[0]]),
            2..=4 => {
                out.push([0, 0, 3, 8, 9][ty as usize]);
                field(&mut out, v)
            }
            5 => {
                out.push(38);
                out.extend(v)
            }
            6 if v.len() == 24 => {
                out.push(38);
                field(&mut out, b"rtsk-source");
                field(
                    &mut out,
                    format!(
                        "{}:{}",
                        crate::hex(&v[..16]),
                        u64::from_be_bytes(v[16..].try_into().unwrap())
                    )
                    .as_bytes(),
                )
            }
            _ => return Err(0x81),
        }
    }
    properties(&out, PUBLISH)?;
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn properties_roundtrip() {
        let props = [
            1, 1, 3, 0, 1, 120, 8, 0, 1, 97, 9, 0, 1, 255, 38, 0, 1, 97, 0, 1, 98, 38, 0, 0, 0, 0,
        ];
        let mut t = properties(&props, PUBLISH).unwrap().tlv;
        assert_eq!(outgoing(&t).unwrap(), props);
        t.extend([6, 0, 24]);
        t.extend([1; 16]);
        t.extend(55u64.to_be_bytes());
        let out = outgoing(&t).unwrap();
        assert!(out.ends_with(format!("{}:55", "01".repeat(16)).as_bytes()));
    }
    #[test]
    fn payload_format() {
        for (indicator, expected) in [(0, Ok(())), (1, Err(0x99))] {
            let Packet::Publish(mut p) = decode(48, &[0, 1, 97, 2, 1, indicator, 255]).unwrap()
            else {
                panic!()
            };
            assert_eq!(p.check_payload(), expected);
            p.value = vec![0, 0xc3, 0xa9];
            assert!(p.check_payload().is_ok());
        }
        assert!(matches!(
            decode(
                16,
                b"\0\x04MQTT\x05\x06\0\0\0\0\0\x02\x01\x01\0\x01a\0\x01\xff"
            ),
            Err(0x99)
        ));
    }
    #[test]
    fn protocol() {
        assert!(matches!(
            decode(16, b"\x00\x04MQTT\x04"),
            Ok(Packet::Legacy)
        ));
        assert!(matches!(
            decode(16, b"\x00\x04MQTT\x05\x02\0\0\0\0\0"),
            Ok(Packet::Connect(_))
        ));
        assert!(matches!(
            decode(130, &[0, 1, 0, 0, 1, 35, 1]),
            Ok(Packet::Subscribe(1, None, _))
        ));
        assert!(matches!(
            decode(162, &[0, 1, 0, 0, 1, 35]),
            Ok(Packet::Unsubscribe(1, _))
        ));
        assert!(matches!(
            decode(224, &[4, 5, 17, 0, 0, 0, 1]),
            Ok(Packet::Disconnect(4, Some(1)))
        ));
        assert!(decode(240, &[]).is_err());
        for size in [0, 1, 127, 128, 16383, 16384] {
            let b = packet(48, &vec![0; size]);
            assert_eq!(frame(&b).unwrap(), Some((b.len() - size, b.len())))
        }
    }
}

#[cfg(test)]
mod validation {
    use super::*;
    #[test]
    fn control_reasons() {
        assert!(matches!(decode(16, b"\0\x04MQTT\x06"), Err(0x84)));
        for r in [
            0, 4, 0x80, 0x81, 0x82, 0x83, 0x90, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
        ] {
            assert!(matches!(decode(224,&[r]),Ok(Packet::Disconnect(c,None)) if c==r));
        }
        for r in [1, 5, 0x84, 0x8d, 0xff] {
            assert!(matches!(decode(224, &[r]), Err(0x81)));
        }
        for kind in [64, 80, 98, 112] {
            assert!(matches!(decode(kind,&[0,1,0,0]),Ok(Packet::Ack(h,1)) if h==kind));
            for bad in [&[0, 0][..], &[0, 1, 255], &[0, 1, 0, 1]] {
                assert!(decode(kind, bad).is_err());
            }
        }
    }
    #[test]
    fn property_types_and_multiplicity() {
        for p in [
            &[1, 1][..],
            &[2, 0, 0, 0, 1],
            &[3, 0, 1, 65],
            &[8, 0, 1, 97],
            &[9, 0, 1, 0],
            &[11, 1],
            &[17, 0, 0, 0, 1],
            &[23, 1],
            &[24, 0, 0, 0, 1],
            &[25, 0],
            &[31, 0, 1, 97],
            &[33, 0, 1],
            &[34, 0, 0],
            &[35, 0, 1],
            &[38, 0, 1, 97, 0, 1, 98],
            &[39, 0, 0, 0, 1],
        ] {
            let ids = &p[..1];
            assert!(properties(p, ids).is_ok());
            assert!(properties(p, &[]).is_err());
            assert!(properties(&p[..p.len() - 1], ids).is_err());
            assert_eq!(properties(&[p, p].concat(), ids).is_ok(), p[0] == 38);
        }
        for p in [
            &[1, 2][..],
            &[8, 0, 1, 35],
            &[11, 0],
            &[23, 2],
            &[25, 2],
            &[33, 0, 0],
            &[35, 0, 0],
            &[39, 0, 0, 0, 0],
        ] {
            assert!(properties(p, &p[..1]).is_err());
        }
        for auth in [21, 22] {
            assert!(matches!(properties(&[auth], &[auth]), Err(0x8c)))
        }
    }
    proptest::proptest! {
        #[test] fn binary_property_roundtrip(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..256)){
            let mut props=vec![9];field(&mut props,&bytes);
            let parsed=properties(&props,PUBLISH).unwrap();
            assert_eq!(outgoing(&parsed.tlv).unwrap(),props);
        }
    }
}
