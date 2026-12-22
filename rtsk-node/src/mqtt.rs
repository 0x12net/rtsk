//! MQTT listeners, bounded authentication and transport state.
pub mod ws;
use argon2::password_hash::phc::PasswordHash;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use rtsk_mqtt::{codec::*, *};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::IsTerminal,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc, oneshot, watch},
    time::{Instant, timeout},
};
pub fn hash_password(password: &[u8]) -> String {
    Argon2::default()
        .hash_password(password)
        .expect("Argon2id with default parameters")
        .to_string()
}

/// Largest memory cost of a settings hash, KiB: four concurrent checks stay within 256 MiB.
const MAX_HASH_MEMORY_KIB: u32 = 65536;

/// Check of a hash from the settings: a PHC string of the Argon2id algorithm (A8). A password
/// is checked against such a hash by [`verify_password`].
pub fn check_hash(hash: &str) -> Result<(), String> {
    let h = PasswordHash::new(hash).map_err(|e| format!("not a PHC-format hash: {e}"))?;
    if h.algorithm.as_str() != "argon2id" {
        return Err(format!(
            "algorithm {}, argon2id required; the hash is produced by rtsk passwd",
            h.algorithm
        ));
    }
    // Argon2 itself checks the parameters (m, t, p) and the salt and hash lengths.
    if argon2::Params::try_from(&h)
        .map_err(|e| e.to_string())?
        .m_cost()
        > MAX_HASH_MEMORY_KIB
        || h.salt.is_none()
        || h.hash.is_none()
    {
        return Err("invalid hash or memory cost over 64 MiB".into());
    }
    Ok(())
}

/// Whether a password matches an Argon2id hash from the settings (A8). The parameters come from the hash.
/// Expensive — tens of milliseconds and 19 MB of memory at the default parameters —
/// so the I/O layer calls it in a separate thread, not in the event loop.
pub fn verify_password(password: &[u8], hash: &str) -> bool {
    let Ok(h) = PasswordHash::new(hash) else {
        return false;
    };
    if h.algorithm.as_str() != "argon2id" {
        return false;
    }
    Argon2::default().verify_password(password, &h).is_ok()
}

pub fn passwd() -> Result<(), String> {
    let p = if std::io::stdin().is_terminal() {
        let p = rpassword::prompt_password("Password: ").map_err(err)?;
        if p != rpassword::prompt_password("Repeat password: ").map_err(err)? {
            return Err("passwords differ".into());
        }
        p
    } else {
        std::io::stdin()
            .lines()
            .next()
            .ok_or("missing password")?
            .map_err(err)?
    };
    if p.is_empty() {
        return Err("empty password".into());
    }
    println!("{}", hash_password(p.as_bytes()));
    Ok(())
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: Vec<SocketAddr>,
    pub ws: Vec<SocketAddr>,
    pub users: Vec<User>,
    pub max_connections: usize,
    pub max_subscriptions: usize,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            listen: vec!["127.0.0.1:1883".parse().unwrap()],
            ws: vec![],
            users: vec![],
            max_connections: 256,
            max_subscriptions: 16384,
        }
    }
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub name: String,
    pub hash: String,
    pub publish: Option<Vec<String>>,
    pub subscribe: Option<Vec<String>>,
}
impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_connections == 0
            || self.max_connections > Semaphore::MAX_PERMITS
            || self.max_subscriptions == 0
        {
            return Err("invalid MQTT limit".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for u in &self.users {
            if u.name.is_empty() || !seen.insert(&u.name) {
                return Err("empty or duplicate MQTT user".into());
            }
            check_hash(&u.hash)?;
            for f in u.publish.iter().chain(&u.subscribe).flatten() {
                if !valid(f) {
                    return Err(format!("invalid MQTT pattern {f}"));
                }
            }
        }
        Ok(())
    }
}
pub struct Request {
    pub origin: u64,
    pub target: Id,
    pub path: String,
    pub value: Vec<u8>,
    pub props: Vec<u8>,
    pub retain: bool,
    pub ttl: Option<u32>,
    pub reply: oneshot::Sender<u8>,
}
pub struct Server {
    pub rx: mpsc::Receiver<Request>,
    state: Arc<State>,
    origin: u64,
}
impl State {
    fn count(&self, key: &'static str, n: u64) {
        *self.counters.lock().unwrap().entry(key).or_default() += n
    }
}
struct State {
    counters: Mutex<BTreeMap<&'static str, u64>>,
    limit: Arc<Semaphore>,
    broker: Mutex<Broker>,
    tx: mpsc::Sender<Request>,
    wake: watch::Sender<()>,
    cfg: Config,
    auth: Arc<Semaphore>,
    fail: Mutex<Throttle>,
    token: AtomicU64,
    own: Id,
}
/// Failed logins per client address. After a failure the address waits 1 s,
/// doubling up to 30 s; logins during the wait are refused before Argon2.
#[derive(Default)]
struct Throttle(BTreeMap<IpAddr, (Instant, u64)>);
impl Throttle {
    fn blocked(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.0
            .retain(|_, (t, _)| now.saturating_duration_since(*t) < Duration::from_secs(300));
        self.0
            .get(&ip)
            .is_some_and(|(t, d)| now.saturating_duration_since(*t) < Duration::from_secs(*d))
    }
    fn failed(&mut self, ip: IpAddr, now: Instant) {
        let delay = self.0.get(&ip).map_or(1, |(_, n)| (2 * n).min(30));
        if self.0.len() >= 4096
            && !self.0.contains_key(&ip)
            && let Some(old) = self.0.iter().min_by_key(|(_, (t, _))| *t).map(|(k, _)| *k)
        {
            self.0.remove(&old);
        }
        self.0.insert(ip, (now, delay));
    }
    fn passed(&mut self, ip: IpAddr) {
        self.0.remove(&ip);
    }
}
struct Value(rtsk_core::record::Record);
impl AsRef<[u8]> for Value {
    fn as_ref(&self) -> &[u8] {
        self.0.value()
    }
}
impl Server {
    /// The manifest's names and the delivery gate of its `accept_to` rules.
    pub fn names(&mut self, names: Names, gate: rtsk_mqtt::Gate) {
        let mut broker = self.state.broker.lock().unwrap();
        broker.set_names(names);
        broker.gate(gate);
        drop(broker);
        // Waiting sessions recheck what they may now be sent.
        self.state.wake.send_replace(());
    }
    pub fn diag(&self, out: &mut BTreeMap<String, u64>) {
        let mut broker = self.state.broker.lock().unwrap();
        if broker.tick(now()) {
            self.state.wake.send_replace(());
        }
        out.insert("mqtt.clients".into(), broker.clients() as u64);
        out.insert("mqtt.sessions".into(), broker.sessions() as u64);
        out.insert(
            "mqtt.connections".into(),
            (self.state.cfg.max_connections - self.state.limit.available_permits()) as u64,
        );
        for (key, n) in self.state.counters.lock().unwrap().iter() {
            out.insert(format!("mqtt.{key}"), *n);
        }
    }
    /// The union of the sessions' filters when it may have changed since
    /// the last call (see [`Broker::changed_filters`]).
    pub fn filters(&self) -> Option<std::collections::BTreeSet<String>> {
        self.state.broker.lock().unwrap().changed_filters()
    }
    pub fn origin(&mut self, origin: u64) {
        self.origin = origin
    }
    pub fn store(&mut self, r: &rtsk_core::record::Record) {
        self.state.broker.lock().unwrap().stored(
            (r.author, r.path.clone()),
            Record {
                value: Arc::new(Value(r.clone())),
                props: r.props().into(),
                retain: r.flags & 3 == 2,
                expires: r.expires,
                origin: self.origin,
            },
        );
        self.state.wake.send_replace(());
    }
    pub fn prune(&mut self, keep: impl Fn(Id, &str) -> bool) {
        self.state.broker.lock().unwrap().prune(keep)
    }
}
/// The runtime's clocks: monotonic for the broker's timers, Unix seconds
/// for record lifetimes.
fn now() -> Now {
    let n = crate::runtime::now();
    Now {
        mono: n.mono,
        unix: n.unix,
    }
}
pub async fn start(cfg: Config, own: Id) -> Result<Server, String> {
    cfg.validate()?;
    let mut listeners = vec![];
    for (ws, addrs) in [(false, &cfg.listen), (true, &cfg.ws)] {
        for addr in addrs {
            listeners.push((TcpListener::bind(addr).await.map_err(err)?, ws));
        }
    }
    let (tx, rx) = mpsc::channel(16);
    let limit = Arc::new(Semaphore::new(cfg.max_connections));
    let state = Arc::new(State {
        counters: Mutex::default(),
        limit: limit.clone(),
        broker: Mutex::new(Broker::new(own, cfg.max_subscriptions)),
        tx,
        wake: watch::channel(()).0,
        cfg,
        auth: Arc::new(Semaphore::new(
            std::thread::available_parallelism()
                .map_or(1, usize::from)
                .saturating_sub(1)
                .clamp(1, 4),
        )),
        fail: Mutex::default(),
        token: AtomicU64::new(1),
        own,
    });
    for (listener, ws) in listeners {
        let state = state.clone();
        let limit = limit.clone();
        tokio::spawn(async move {
            loop {
                let result = tokio::select! {_=state.tx.closed()=>break,r=listener.accept()=>r};
                let Ok((socket, addr)) = result else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(slot) = limit.clone().try_acquire_owned() else {
                    state.count("limit", 1);
                    continue;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    serve(state, socket, ws, addr.ip()).await;
                });
            }
        });
    }
    Ok(Server {
        rx,
        state,
        origin: 0,
    })
}
struct Transport {
    state: Arc<State>,
    socket: TcpStream,
    ws: bool,
    decoder: ws::Decoder,
    raw: Vec<u8>,
    buf: Vec<u8>,
    pos: usize,
    max: usize,
}
type ResultCode<T> = Result<T, u8>;
impl Transport {
    async fn raw_write(&mut self, b: &[u8]) -> ResultCode<()> {
        timeout(Duration::from_secs(60), self.socket.write_all(b))
            .await
            .map_err(|_| 0)?
            .map_err(|_| 0)
    }
    async fn send(&mut self, b: &[u8]) -> ResultCode<()> {
        if b.is_empty() {
            return Ok(());
        }
        self.state.count("tx_bytes", b.len() as u64);
        if b.len() > self.max {
            return Err(0x95);
        }
        if self.ws {
            let mut frame = vec![];
            ws::binary(&mut frame, b);
            self.raw_write(&frame).await
        } else {
            self.raw_write(b).await
        }
    }
    async fn publish(&mut self, out: Outbound) -> ResultCode<()> {
        use std::io::IoSlice;
        let payload = out.payload.as_ref().as_ref();
        let len = out.header.len() + payload.len();
        self.state.count("tx_bytes", len as u64);
        let mut frame = Vec::new();
        if self.ws {
            ws::header(&mut frame, 2, len);
        }
        let mut parts = &mut [
            IoSlice::new(&frame),
            IoSlice::new(&out.header),
            IoSlice::new(payload),
        ][..];
        timeout(Duration::from_secs(60), async {
            while !parts.is_empty() {
                let n = self.socket.write_vectored(parts).await.map_err(|_| 0)?;
                if n == 0 {
                    return Err(0);
                }
                IoSlice::advance_slices(&mut parts, n);
            }
            Ok(())
        })
        .await
        .map_err(|_| 0)?
    }
    async fn read(&mut self) -> ResultCode<()> {
        let mut b = [0; 8192];
        let n = self.socket.read(&mut b).await.map_err(|_| 0)?;
        if n == 0 {
            return Err(0);
        }
        if self.ws {
            self.raw.extend(&b[..n])
        } else {
            self.buf.extend(&b[..n])
        }
        Ok(())
    }
    async fn handshake(&mut self) -> ResultCode<()> {
        while self.ws {
            match ws::handshake(&self.raw) {
                ws::Handshake::Accept { response, used } => {
                    self.raw_write(&response).await?;
                    self.raw.drain(..used);
                    break;
                }
                ws::Handshake::Refuse { response, why } => {
                    let _ = why;
                    self.state.count("ws_refused", 1);
                    self.raw_write(&response).await?;
                    return Err(0);
                }
                ws::Handshake::Partial => self.read().await?,
            }
        }
        Ok(())
    }
    async fn receive(&mut self, ready: bool) -> ResultCode<Packet> {
        let cap = if ready {
            ws::MAX_FRAME
        } else {
            ws::MAX_FRAME_BEFORE_CONNECT
        };
        loop {
            let b = &self.buf[self.pos..];
            if let Some((offset, n)) = frame(b)? {
                if n > cap {
                    return Err(0x95);
                }
                self.state.count("rx_bytes", n as u64);
                let p = decode(b[0], &b[offset..n]);
                self.pos += n;
                return p;
            }
            if b.len() > cap {
                return Err(0x95);
            }
            if self.pos != 0 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            if self.ws {
                match self.decoder.decode(&self.raw, cap) {
                    Err(e) => {
                        let mut resp = vec![];
                        ws::close(&mut resp, e.code);
                        self.raw_write(&resp).await?;
                        return Err(0);
                    }
                    Ok(Some((f, n))) => {
                        self.raw.drain(..n);
                        let mut resp = vec![];
                        match f {
                            ws::Frame::Data(b) => self.buf.extend(b),
                            ws::Frame::Pong => (),
                            ws::Frame::Ping(v) => {
                                ws::pong(&mut resp, &v);
                                self.raw_write(&resp).await?
                            }
                            ws::Frame::Close(c) => {
                                ws::close(&mut resp, c.unwrap_or(ws::CLOSE_NORMAL));
                                self.raw_write(&resp).await?;
                                return Err(0);
                            }
                        }
                        continue;
                    }
                    Ok(None) => (),
                }
            }
            self.read().await?;
        }
    }
}
async fn login(
    state: &State,
    io: &mut Transport,
    ip: IpAddr,
) -> ResultCode<(Box<Connect>, Rights)> {
    io.handshake().await?;
    let mut c = match io.receive(false).await? {
        Packet::Legacy => {
            io.send(&[32, 2, 0, 1]).await?;
            return Err(0);
        }
        Packet::Connect(c) => c,
        _ => return Err(0x82),
    };
    io.max = c.props.max.unwrap_or(u32::MAX) as usize;
    if c.id.is_empty() && !c.clean {
        return Err(0x85);
    }
    if state.fail.lock().unwrap().blocked(ip, Instant::now()) {
        return Err(0x86);
    }
    let u = state.cfg.users.iter().find(|u| u.name == c.user);
    let hash = u.or(state.cfg.users.first()).ok_or(0x87)?.hash.clone();
    let pass = c.password.take().unwrap_or_default();
    let permit = state.auth.clone().acquire_owned().await.map_err(|_| 0)?;
    // A burst of logins from one address waits here; once one fails, the rest
    // are refused without Argon2.
    if state.fail.lock().unwrap().blocked(ip, Instant::now()) {
        return Err(0x86);
    }
    let ok = tokio::task::spawn_blocking(move || {
        let _p = permit;
        verify_password(&pass, &hash) && !pass.is_empty()
    })
    .await
    .map_err(|_| 0)?;
    let Some(u) = u.filter(|_| ok) else {
        state.fail.lock().unwrap().failed(ip, Instant::now());
        return Err(0x86);
    };
    state.fail.lock().unwrap().passed(ip);
    let expand = |list: &Option<Vec<String>>| {
        list.as_ref().map(|l| {
            l.iter()
                .map(|p| p.replace("{self}", &hex(&state.own)))
                .collect()
        })
    };
    Ok((
        c,
        Rights {
            publish: expand(&u.publish),
            subscribe: expand(&u.subscribe),
        },
    ))
}
async fn serve(s: Arc<State>, socket: TcpStream, ws: bool, ip: IpAddr) {
    let _ = socket.set_nodelay(true);
    let mut io = Transport {
        state: s.clone(),
        socket,
        ws,
        decoder: Default::default(),
        raw: vec![],
        buf: vec![],
        pos: 0,
        max: MAX_PACKET,
    };
    let (mut connect, rights) = match timeout(Duration::from_secs(10), login(&s, &mut io, ip)).await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(code)) if code != 0 => {
            s.count(
                if code == 0x86 {
                    "auth_failures"
                } else {
                    "refused"
                },
                1,
            );
            let _ = io.send(&connack(code, false, None)).await;
            return;
        }
        _ => return,
    };
    s.count("connects", 1);
    let token = s.token.fetch_add(1, Ordering::Relaxed);
    let assigned = connect.id.is_empty();
    if assigned {
        connect.id = format!("rtsk-auto-{token}")
    }
    let (mut c, present) = s
        .broker
        .lock()
        .unwrap()
        .open(&connect, rights, token, now());
    s.wake.send_replace(());
    let mut will = connect.will.take();
    let reply = connack(0, present, assigned.then_some(&connect.id));
    if io.send(&reply).await.is_ok() {
        match run(&s, &mut io, &mut c, connect.keep).await {
            Ok(false) => will = None,
            Err(reason) if reason != 0 => {
                s.count(
                    if reason == 0x8d {
                        "timeouts"
                    } else {
                        "protocol_errors"
                    },
                    1,
                );
                let _ = io.send(&packet(224, &[reason])).await;
            }
            _ => (),
        }
    }
    let mut b = s.broker.lock().unwrap();
    if let Some(p) = will {
        let ttl = p
            .props
            .ttl
            .map_or(rtsk_core::consts::APP_TTL, u64::from)
            .min(rtsk_core::consts::TTL_MAX);
        if b.will(&c, p, ttl, now()).is_ok() {
            s.wake.send_replace(());
        }
    }
    b.close(&c, now());
}
async fn run(s: &State, io: &mut Transport, c: &mut Connection, keep: u16) -> ResultCode<bool> {
    let mut wake = s.wake.subscribe();
    let interval = Duration::from_millis(if keep == 0 {
        u32::MAX as u64
    } else {
        keep as u64 * 1500
    });
    let mut deadline = Instant::now() + interval;
    loop {
        if !s.broker.lock().unwrap().active(c) {
            return Err(0x8e);
        }
        let outbound = s.broker.lock().unwrap().outbound(c, now().unix);
        let sent = outbound.is_some();
        if let Some(out) = outbound {
            io.publish(out).await?;
            s.count("sent", 1);
        }
        let p = tokio::select! {
        biased;
        _=s.tx.closed()=>return Err(0x8b),
        _=tokio::time::sleep_until(deadline),if keep>0=>return Err(0x8d),
        packet=io.receive(true)=>packet?,
        _=wake.changed()=>continue,
        _=tokio::task::yield_now(),if sent=>continue,
        };
        deadline = Instant::now() + interval;
        let reply = match p {
            Packet::Publish(mut p) => {
                c.resolve(&mut p)?;
                let duplicate = s.broker.lock().unwrap().duplicate(c, &p);
                let route = s.broker.lock().unwrap().route(c, &p);
                let code = if let Some(code) = duplicate {
                    code
                } else {
                    match route {
                        Ok((target, path)) => {
                            let (reply, rx) = oneshot::channel();
                            let req = Request {
                                origin: c.token,
                                target,
                                path,
                                value: std::mem::take(&mut p.value),
                                props: std::mem::take(&mut p.props.tlv),
                                retain: p.flags & 1 != 0,
                                ttl: p.props.ttl,
                                reply,
                            };
                            s.tx.send(req).await.map_err(|_| 0x8b)?;
                            rx.await.map_err(|_| 0x8b)?
                        }
                        Err(code) => code,
                    }
                };
                s.count(
                    if duplicate.is_some() {
                        "duplicates"
                    } else {
                        match code {
                            0 => "publishes",
                            0x87 => "acl_pub",
                            0x95 => "oversized",
                            0x90 => "topic_errors",
                            _ => "publish_rejected",
                        }
                    },
                    1,
                );
                if code == 0x93 || code != 0 && p.id == 0 {
                    return Err(code);
                }
                s.broker.lock().unwrap().finish(c, &p, code)
            }
            Packet::Disconnect(reason, expiry) => {
                if let Some(expiry) = expiry {
                    if c.expiry == 0 && expiry > 0 {
                        return Err(0x82);
                    }
                    c.expiry = expiry;
                }
                return Ok(reason == 4);
            }
            other => {
                let reply = s.broker.lock().unwrap().control(c, other)?;
                if reply.first() == Some(&144)
                    && let Some((offset, _)) = frame(&reply)?
                {
                    for code in &reply[offset + 3..] {
                        s.count(
                            if *code < 128 {
                                "subscriptions"
                            } else {
                                "subscribe_rejected"
                            },
                            1,
                        );
                        match code {
                            0x87 => s.count("acl_sub", 1),
                            0x97 => s.count("subscribe_limit", 1),
                            _ => (),
                        }
                    }
                }
                reply
            }
        };
        io.send(&reply).await?;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {#[test]fn ws_fuzz(buf in proptest::collection::vec(any::<u8>(),0..1000)){
    let _=ws::handshake(&buf);let _=ws::Decoder::default().decode(&buf,ws::MAX_FRAME);
    }}
    #[test]
    fn failed_logins_pause_the_address() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        let t = Instant::now();
        let s = Duration::from_secs;
        let mut f = Throttle::default();
        assert!(!f.blocked(ip, t));
        f.failed(ip, t);
        assert!(f.blocked(ip, t + Duration::from_millis(999)) && !f.blocked(other, t));
        assert!(!f.blocked(ip, t + s(1)));
        f.failed(ip, t + s(1));
        assert!(f.blocked(ip, t + s(2)) && !f.blocked(ip, t + s(3)));
        for i in 0..8 {
            f.failed(ip, t + s(10 + i));
        }
        assert!(f.blocked(ip, t + s(46)) && !f.blocked(ip, t + s(47)));
        f.passed(ip);
        assert!(!f.blocked(ip, t + s(17)));
        let mut full = Throttle::default();
        for i in 0..4096u32 {
            full.failed(
                std::net::Ipv4Addr::from(i).into(),
                t + Duration::from_millis(i.into()),
            );
        }
        full.failed(other, t + s(5));
        assert!(full.blocked(other, t + s(5)) && full.0.len() == 4096);
        assert!(
            !full
                .0
                .contains_key(&IpAddr::from(std::net::Ipv4Addr::from(0)))
        );
    }
    async fn login_reply(port: u16, password: &[u8]) -> Vec<u8> {
        let mut body = b"\0\x04MQTT\x05\xc2\0\0\0\0\0".to_vec();
        field(&mut body, b"app");
        field(&mut body, password);
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(&packet(16, &body)).await.unwrap();
        let mut reply = vec![0; 64];
        let n = timeout(Duration::from_millis(900), s.read(&mut reply))
            .await
            .expect("refusal without a delay")
            .unwrap();
        reply.truncate(n);
        reply
    }
    #[tokio::test]
    async fn refused_login_releases_its_slot_at_once() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let cfg = Config {
            listen: vec![([127, 0, 0, 1], port).into()],
            users: vec![User {
                name: "app".into(),
                hash: hash_password(b"secret"),
                publish: None,
                subscribe: None,
            }],
            max_connections: 1,
            ..Default::default()
        };
        let _server = start(cfg, [1; 16]).await.unwrap();
        // Each refusal arrives at once and frees the only slot for the next login.
        assert_eq!(login_reply(port, b"wrong").await[3], 0x86);
        assert_eq!(login_reply(port, b"secret").await[3], 0x86);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(login_reply(port, b"secret").await[3], 0);
    }
    /// The README's rights for a request worker pass the settings check.
    #[test]
    fn request_rights_with_self() {
        let user = |sub: &str| User {
            name: "sensor".into(),
            hash: hash_password(b"x"),
            publish: Some(vec!["{self}/sensors/#".into()]),
            subscribe: Some(vec![sub.into()]),
        };
        let mut c = Config {
            users: vec![user("+/_to/{self}/cmd/#")],
            ..Default::default()
        };
        assert!(c.validate().is_ok());
        c.users = vec![user("+/cmd/{self}")];
        assert!(c.validate().is_err());
    }
    #[test]
    fn hash_limit() {
        let hash = hash_password(b"hello");
        assert!(check_hash(&hash).is_ok());
        assert!(check_hash(&hash.replace("m=19456", "m=2097152")).is_err());
        assert!(check_hash(&hash.replace("m=19456", "m=65537")).is_err());
        assert!(check_hash(&hash.replace("m=19456", "m=65536")).is_ok());
    }
}
