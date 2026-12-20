//! A minimal WebSocket server (RFC 6455) for MQTT over WebSocket (A8, MQTT.md,
//! section 2a; section 6 of the MQTT 3.1.1 standard): no I/O, parsing only.
//!
//! - **handshake** — a `GET /mqtt` request with `Upgrade: websocket`, `Connection: Upgrade`,
//!   `Sec-WebSocket-Key` and `Sec-WebSocket-Version: 13`. The answer is `101` with
//!   `Sec-WebSocket-Accept` and the `mqtt` subprotocol if the client offered it.
//!   Another version gets `426` with `Sec-WebSocket-Version: 13`, any other request `404`
//!   (A8);
//! - **frames** — from the client only masked ones. The content of binary frames and their
//!   continuations is the MQTT byte stream: a packet may span several frames, a frame may hold
//!   several packets. A text frame closes with code 1003 (section 6 of MQTT: binary
//!   frames only), ping gets pong, close gets a reply close. Server frames are binary,
//!   unmasked, one frame per chunk of bytes.
//!
//! There are no extensions (compression): the `Sec-WebSocket-Extensions` header is ignored.

use base64::Engine;
pub const MAX_FRAME: usize = rtsk_mqtt::MAX_PACKET;
pub const MAX_FRAME_BEFORE_CONNECT: usize = 17408;
pub const MAX_REQUEST: usize = 8192;
use sha1::{Digest, Sha1};

/// MQTT over WebSocket path (A8).
pub const PATH: &str = "/mqtt";

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Result of parsing a handshake request.
#[derive(Debug, PartialEq, Eq)]
pub enum Handshake {
    /// The headers did not arrive whole.
    Partial,
    /// Accept: the `101` response and how many buffer bytes the request took (frames follow after them).
    Accept { response: Vec<u8>, used: usize },
    /// Refuse: a response (`404`, `426`) and a reason for the log.
    Refuse {
        response: Vec<u8>,
        why: &'static str,
    },
}

/// `Sec-WebSocket-Accept` for the client key.
pub fn accept_key(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

fn status(code: u16, reason: &str, extra: &str) -> Vec<u8> {
    format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n{extra}\r\n")
        .into_bytes()
}

fn not_found(why: &'static str) -> Handshake {
    Handshake::Refuse {
        response: status(404, "Not Found", ""),
        why,
    }
}

/// Parses a handshake request from the start of `buf`.
pub fn handshake(buf: &[u8]) -> Handshake {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() > MAX_REQUEST {
            return Handshake::Refuse {
                response: status(431, "Request Header Fields Too Large", ""),
                why: "request headers above the limit",
            };
        }
        return Handshake::Partial;
    };
    if end + 4 > MAX_REQUEST {
        return Handshake::Refuse {
            response: status(431, "Request Header Fields Too Large", ""),
            why: "request headers above the limit",
        };
    }
    let Ok(head) = std::str::from_utf8(&buf[..end]) else {
        return not_found("request not in UTF-8");
    };
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (method, target, version) = (first.next(), first.next(), first.next());
    let path = target.map(|t| t.split('?').next().unwrap_or(t));
    if path != Some(PATH) {
        return not_found("path is not /mqtt");
    }
    if method != Some("GET") || version != Some("HTTP/1.1") {
        return not_found("not GET HTTP/1.1");
    }
    let mut upgrade = false;
    let mut connection = false;
    let mut key = None;
    let mut ws_version = None;
    let mut mqtt = false;
    for l in lines {
        let Some((name, value)) = l.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let tokens = || value.split(',').map(str::trim);
        match name.trim().to_ascii_lowercase().as_str() {
            "upgrade" => upgrade |= tokens().any(|t| t.eq_ignore_ascii_case("websocket")),
            "connection" => connection |= tokens().any(|t| t.eq_ignore_ascii_case("upgrade")),
            "sec-websocket-key" => key = Some(value),
            "sec-websocket-version" => ws_version = Some(value),
            "sec-websocket-protocol" => mqtt |= tokens().any(|t| t == "mqtt"),
            _ => {}
        }
    }
    let (true, true, Some(key)) = (upgrade, connection, key) else {
        return not_found("not a WebSocket request");
    };
    if ws_version != Some("13") {
        return Handshake::Refuse {
            response: status(426, "Upgrade Required", "Sec-WebSocket-Version: 13\r\n"),
            why: "WebSocket version is not 13",
        };
    }
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n",
        accept_key(key)
    );
    if mqtt {
        response.push_str("Sec-WebSocket-Protocol: mqtt\r\n");
    }
    response.push_str("\r\n");
    Handshake::Accept {
        response: response.into_bytes(),
        used: end + 4,
    }
}

/// Close codes (RFC 6455, section 7.4.1).
pub const CLOSE_NORMAL: u16 = 1000;
pub const CLOSE_PROTOCOL: u16 = 1002;
pub const CLOSE_UNSUPPORTED: u16 = 1003;
pub const CLOSE_TOO_BIG: u16 = 1009;

/// What came from the client.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    /// MQTT bytes from a binary frame or continuation.
    Data(Vec<u8>),
    /// Ping: answer with a pong with the same content.
    Ping(Vec<u8>),
    /// Pong: do nothing.
    Pong,
    /// The client closes the connection (a code, if any): answer with close and close.
    Close(Option<u16>),
}

/// A frame error: close the connection with a code.
#[derive(Debug, PartialEq, Eq)]
pub struct FrameError {
    pub code: u16,
    pub why: &'static str,
}

fn ferr(code: u16, why: &'static str) -> FrameError {
    FrameError { code, why }
}

/// Parsing of client frames with continuations.
#[derive(Default)]
pub struct Decoder {
    /// A binary message of several frames is in progress.
    in_message: bool,
}

impl Decoder {
    /// Parses one frame from the start of `buf`: `Ok(None)` — the frame did not arrive whole;
    /// otherwise the frame and the number of bytes taken. The frame content is at most `max` bytes.
    pub fn decode(&mut self, buf: &[u8], max: usize) -> Result<Option<(Frame, usize)>, FrameError> {
        if buf.len() < 2 {
            return Ok(None);
        }
        let (b0, b1) = (buf[0], buf[1]);
        let fin = b0 & 0x80 != 0;
        if b0 & 0x70 != 0 {
            return Err(ferr(CLOSE_PROTOCOL, "RSV bits without extensions"));
        }
        let opcode = b0 & 0x0f;
        if b1 & 0x80 == 0 {
            return Err(ferr(CLOSE_PROTOCOL, "client frame without a mask"));
        }
        let (len, mut pos) = match b1 & 0x7f {
            126 => {
                if buf.len() < 4 {
                    return Ok(None);
                }
                (u16::from_be_bytes([buf[2], buf[3]]) as u64, 4)
            }
            127 => {
                if buf.len() < 10 {
                    return Ok(None);
                }
                (
                    u64::from_be_bytes(buf[2..10].try_into().expect("8 bytes")),
                    10,
                )
            }
            n => (n as u64, 2),
        };
        let control = opcode & 0x08 != 0;
        if control && (len > 125 || !fin) {
            return Err(ferr(
                CLOSE_PROTOCOL,
                "control frame longer than 125 bytes or fragmented",
            ));
        }
        if len > max as u64 {
            return Err(ferr(CLOSE_TOO_BIG, "frame above the limit"));
        }
        let len = len as usize;
        if buf.len() < pos + 4 + len {
            return Ok(None);
        }
        let mask: [u8; 4] = buf[pos..pos + 4].try_into().expect("4 bytes");
        pos += 4;
        let payload: Vec<u8> = buf[pos..pos + len]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        let used = pos + len;
        let frame = match opcode {
            0x0 => {
                if !self.in_message {
                    return Err(ferr(CLOSE_PROTOCOL, "continuation without a message start"));
                }
                self.in_message = !fin;
                Frame::Data(payload)
            }
            0x2 => {
                if self.in_message {
                    return Err(ferr(
                        CLOSE_PROTOCOL,
                        "a new message in the middle of a fragmented one",
                    ));
                }
                self.in_message = !fin;
                Frame::Data(payload)
            }
            0x1 => {
                return Err(ferr(
                    CLOSE_UNSUPPORTED,
                    "text frame: MQTT allows binary only",
                ));
            }
            0x8 => Frame::Close(
                (payload.len() >= 2).then(|| u16::from_be_bytes([payload[0], payload[1]])),
            ),
            0x9 => Frame::Ping(payload),
            0xA => Frame::Pong,
            _ => return Err(ferr(CLOSE_PROTOCOL, "unknown frame opcode")),
        };
        Ok(Some((frame, used)))
    }
}

/// Appends a server frame (unmasked, FIN) with `opcode`.
fn write_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) {
    header(out, opcode, payload.len());
    out.extend_from_slice(payload);
}

pub(super) fn header(out: &mut Vec<u8>, opcode: u8, len: usize) {
    out.push(0x80 | opcode);
    match len {
        n if n < 126 => out.push(n as u8),
        n if n <= u16::MAX as usize => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
}

/// A binary frame with MQTT bytes.
pub fn binary(out: &mut Vec<u8>, payload: &[u8]) {
    write_frame(out, 0x2, payload);
}

pub fn pong(out: &mut Vec<u8>, payload: &[u8]) {
    write_frame(out, 0xA, payload);
}

pub fn close(out: &mut Vec<u8>, code: u16) {
    write_frame(out, 0x8, &code.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client frame with a mask.
    pub fn client_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![(fin as u8) << 7 | opcode];
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        match payload.len() {
            n if n < 126 => out.push(0x80 | n as u8),
            n if n <= u16::MAX as usize => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        out
    }

    #[test]
    fn accept_key_rfc_example() {
        // RFC 6455, section 1.3.
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    const REQ: &str = "GET /mqtt HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
        Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n";

    #[test]
    fn handshake_accepts_mqtt() {
        let mut buf = REQ.as_bytes().to_vec();
        assert_eq!(handshake(&buf[..20]), Handshake::Partial);
        buf.extend_from_slice(&[0x82, 0x80]);
        let Handshake::Accept { response, used } = handshake(&buf) else {
            panic!("not accepted");
        };
        assert_eq!(used, REQ.len());
        let r = String::from_utf8(response).unwrap();
        assert!(r.starts_with("HTTP/1.1 101 "), "{r}");
        assert!(r.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        assert!(r.contains("Sec-WebSocket-Protocol: mqtt\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
    }

    #[test]
    fn handshake_refusals() {
        let refused = |req: &str| match handshake(req.as_bytes()) {
            Handshake::Refuse { response, .. } => String::from_utf8(response).unwrap(),
            h => panic!("{h:?}"),
        };
        assert!(refused(&REQ.replace("/mqtt", "/")).starts_with("HTTP/1.1 404 "));
        assert!(refused(&REQ.replace("/mqtt", "/mqttx")).starts_with("HTTP/1.1 404 "));
        assert!(refused("GET /mqtt HTTP/1.1\r\nHost: x\r\n\r\n").starts_with("HTTP/1.1 404 "));
        assert!(refused("POST /mqtt HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404 "));
        let r = refused(&REQ.replace("Version: 13", "Version: 8"));
        assert!(r.starts_with("HTTP/1.1 426 ") && r.contains("Sec-WebSocket-Version: 13"));
        // A path with query parameters is the same path.
        assert!(matches!(
            handshake(REQ.replace("/mqtt", "/mqtt?x=1").as_bytes()),
            Handshake::Accept { .. }
        ));
        assert!(matches!(
            handshake(&vec![b'a'; MAX_REQUEST + 1]),
            Handshake::Refuse { .. }
        ));
    }

    #[test]
    fn frames_and_continuations() {
        let mut d = Decoder::default();
        let mut buf = client_frame(false, 0x2, b"ab");
        buf.extend(client_frame(true, 0x0, b"cd"));
        buf.extend(client_frame(true, 0x9, b"p"));
        buf.extend(client_frame(true, 0x2, &vec![7; 300]));
        buf.extend(client_frame(true, 0x8, &1000u16.to_be_bytes()));
        let mut got = Vec::new();
        let mut rest = &buf[..];
        while let Some((f, used)) = d.decode(rest, MAX_FRAME).unwrap() {
            got.push(f);
            rest = &rest[used..];
        }
        assert!(rest.is_empty());
        assert_eq!(
            got,
            vec![
                Frame::Data(b"ab".to_vec()),
                Frame::Data(b"cd".to_vec()),
                Frame::Ping(b"p".to_vec()),
                Frame::Data(vec![7; 300]),
                Frame::Close(Some(1000)),
            ]
        );
        // An incomplete frame.
        let f = client_frame(true, 0x2, &[1; 70_000]);
        assert_eq!(Decoder::default().decode(&f[..100], MAX_FRAME), Ok(None));
        assert!(Decoder::default().decode(&f, MAX_FRAME).unwrap().is_some());
        // Before the password check: at most an MQTT packet and headroom.
        let err = Decoder::default().decode(&f[..100], MAX_FRAME_BEFORE_CONNECT);
        assert_eq!(err.unwrap_err().code, CLOSE_TOO_BIG);
        let ok = client_frame(true, 0x2, &vec![1; MAX_FRAME_BEFORE_CONNECT]);
        let got = Decoder::default().decode(&ok, MAX_FRAME_BEFORE_CONNECT);
        assert!(got.unwrap().is_some());
    }

    #[test]
    fn frame_errors() {
        let code = |b: &[u8]| Decoder::default().decode(b, MAX_FRAME).unwrap_err().code;
        assert_eq!(code(&client_frame(true, 0x1, b"x")), CLOSE_UNSUPPORTED);
        assert_eq!(code(&client_frame(true, 0x0, b"x")), CLOSE_PROTOCOL);
        assert_eq!(code(&[0x82, 0x01, 0x00]), CLOSE_PROTOCOL);
        assert_eq!(code(&client_frame(false, 0x9, b"x")), CLOSE_PROTOCOL);
        let mut big = vec![0x82, 0xff];
        big.extend_from_slice(&(MAX_FRAME as u64 + 1).to_be_bytes());
        assert_eq!(code(&big), CLOSE_TOO_BIG);
    }

    #[test]
    fn server_frames() {
        let mut out = Vec::new();
        binary(&mut out, b"hi");
        assert_eq!(out, [0x82, 2, b'h', b'i']);
        out.clear();
        binary(&mut out, &[0; 200]);
        assert_eq!(&out[..4], &[0x82, 126, 0, 200]);
        out.clear();
        close(&mut out, CLOSE_NORMAL);
        assert_eq!(out, [0x88, 2, 0x03, 0xe8]);
    }
}

#[cfg(test)]
mod integration {
    use super::super::*;
    #[tokio::test]
    async fn websocket_level_four_refused() {
        let output = websocket(b"\x10\x07\x00\x04MQTT\x04").await;
        assert!(output.ends_with(&[130, 4, 32, 2, 0, 1]));
    }
    #[tokio::test]
    async fn websocket_auth_then_ping() {
        let mut body = b"\x00\x04MQTT\x05\xc2\0\x3c\x00".to_vec();
        for val in [b"app".as_slice(), b"user", b"pass"] {
            field(&mut body, val)
        }
        let mut bytes = packet(16, &body);
        bytes.extend([192, 0, 224, 0]);
        let output = websocket(&bytes).await;
        let i = output.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(output[i], 130);
        assert_eq!(output[i + 2], 32);
        assert_eq!(output[i + 5], 0);
        assert!(output.ends_with(&[130, 2, 208, 0]));
    }
    async fn websocket(bytes: &[u8]) -> Vec<u8> {
        let server = start(
            Config {
                listen: vec![],
                users: vec![User {
                    name: "user".into(),
                    hash: hash_password(b"pass"),
                    publish: None,
                    subscribe: None,
                }],
                ..Config::default()
            },
            [1; 16],
        )
        .await
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, addr) = listener.accept().await.unwrap();
        let task = tokio::spawn(serve(server.state, socket, true, addr.ip()));
        let mut request=b"GET /mqtt HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n".to_vec();
        request.extend(super::tests::client_frame(true, 2, bytes));
        client.write_all(&request).await.unwrap();
        let mut output = vec![];
        timeout(Duration::from_secs(2), client.read_to_end(&mut output))
            .await
            .unwrap()
            .unwrap();
        task.await.unwrap();
        assert!(output.starts_with(b"HTTP/1.1 101"));
        output
    }
}
