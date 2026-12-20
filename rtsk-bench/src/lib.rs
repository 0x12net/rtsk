//! Minimal MQTT 5 measurement client for controlled local workloads.
pub mod payload;
use std::io::{self, Read, Write};
use std::net::TcpStream;

fn var(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let b = (n % 128) as u8;
        n /= 128;
        out.push(if n == 0 { b } else { b | 128 });
        if n == 0 {
            break;
        }
    }
}
fn string(v: &mut Vec<u8>, s: &str) {
    v.extend(u16::try_from(s.len()).unwrap().to_be_bytes());
    v.extend(s.as_bytes())
}
fn read_var(s: &mut impl Read) -> io::Result<usize> {
    let mut result = 0;
    for shift in [0, 7, 14, 21] {
        let mut b = [0];
        s.read_exact(&mut b)?;
        result |= ((b[0] & 127) as usize) << shift;
        if b[0] < 128 {
            return Ok(result);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}
pub struct Client(TcpStream);
impl Client {
    fn send(&mut self, h: u8, data: &[u8]) -> io::Result<()> {
        let mut msg = vec![h];
        var(data.len(), &mut msg);
        msg.extend(data);
        self.0.write_all(&msg)
    }
    fn read(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let mut h = [0];
        self.0.read_exact(&mut h)?;
        let n = read_var(&mut self.0)?;
        if n > 2 * 1024 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut body = vec![0; n];
        self.0.read_exact(&mut body)?;
        Ok((h[0], body))
    }
    pub fn open(client: &str) -> io::Result<Self> {
        let mut s = Self(TcpStream::connect("127.0.0.1:1883")?);
        s.0.set_nodelay(true)?;
        let mut data = vec![0, 4, 77, 81, 84, 84, 5, 194, 0, 0, 0];
        for name in [client, "bench", "stand-password"] {
            string(&mut data, name)
        }
        s.send(16, &data)?;
        let (h, response) = s.read()?;
        if h != 32 || response.get(1) != Some(&0) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(s)
    }
    pub fn publish(&mut self, topic: &str, value: &[u8]) -> io::Result<()> {
        self.publish_expect(topic, value, 0)
    }
    pub fn publish_expect(&mut self, topic: &str, value: &[u8], code: u8) -> io::Result<()> {
        let mut data = Vec::new();
        string(&mut data, topic);
        data.extend([0, 1, 0]);
        data.extend(value);
        self.send(0x33, &data)?;
        let (h, response) = self.read()?;
        if h != 64
            || !response.starts_with(&[0, 1])
            || response.get(2).copied().unwrap_or(0) != code
        {
            return Err(io::Error::other(format!("PUBACK {response:?}")));
        }
        Ok(())
    }
    pub fn subscribe(&mut self) -> io::Result<()> {
        let mut data = vec![0, 1, 0];
        string(&mut data, "+/bench/#");
        data.push(0);
        self.send(130, &data)?;
        let (h, response) = self.read()?;
        if h != 144 || response.last().is_none_or(|v| *v >= 128) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    pub fn next_value(&mut self) -> io::Result<(String, Vec<u8>)> {
        let (h, msg) = self.read()?;
        if h >> 4 != 3 || msg.len() < 3 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let n = u16::from_be_bytes([msg[0], msg[1]]) as usize;
        let mut rest = msg.get(n + 2..).ok_or(io::ErrorKind::InvalidData)?;
        let props = read_var(&mut rest)?;
        let topic = std::str::from_utf8(&msg[2..2 + n]).map_err(|_| io::ErrorKind::InvalidData)?;
        Ok((
            topic.to_string(),
            rest.get(props..)
                .ok_or(io::ErrorKind::InvalidData)?
                .to_vec(),
        ))
    }
}
#[test]
fn lengths() {
    for i in [0, 127, 128, 255, 65536, 268435455] {
        let mut b = vec![];
        var(i, &mut b);
        assert_eq!(read_var(&mut b.as_slice()).unwrap(), i)
    }
    assert!(read_var(&mut &[255; 4][..]).is_err())
}
