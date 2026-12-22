//! Single owner of the core. All durable sequence grants are synced before use.
//!
//! One thread runs the core, the sockets and MQTT. Argon2 checks and
//! snapshots run on the blocking pool; the rare seq and trust file writes
//! stay inline, their fsync pauses the loop and the socket buffers absorb it.
use crate::{
    admin::SIGNED_MAX,
    config::{Config, Log},
    keys, mqtt, trust,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use nix::{
    getsockopt_impl, libc, setsockopt_impl, sockopt_impl,
    sys::socket::{getsockopt, setsockopt, sockopt},
    time::{ClockId, clock_gettime},
};
use rtsk_core::{
    consts::*,
    manifest::accepts,
    node::{Command, Config as CoreConfig, Node, Now},
    record::Reason,
};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UdpSocket, UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, mpsc, oneshot},
    time::{Instant, MissedTickBehavior, interval, timeout},
};
type Result<T> = std::result::Result<T, String>;
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
/// Unix milliseconds of the system clock: log times and snapshot metrics.
fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
/// The times of a core event: CLOCK_BOOTTIME, which no clock step moves and
/// which counts suspend, for protocol timers; Unix seconds for lifetimes.
pub(crate) fn now() -> Now {
    // Linux always has CLOCK_BOOTTIME.
    let boot = clock_gettime(ClockId::CLOCK_BOOTTIME).expect("CLOCK_BOOTTIME");
    Now {
        mono: boot.tv_sec() as u64 * 1000 + boot.tv_nsec() as u64 / 1_000_000,
        unix: wall_ms() / 1000,
    }
}
impl Log {
    fn write(&self, level: &str, mut row: Value) {
        let levels = ["error", "warn", "info", "debug"];
        if levels.iter().position(|x| *x == level) > levels.iter().position(|x| *x == self.level) {
            return;
        }
        if !row.is_object() {
            row = json!({"event":"core","message":row});
        }
        // The core's `t` is monotonic: a log line carries the wall time.
        row["t"] = wall_ms().into();
        row["level"] = level.into();
        if self.format == "json" {
            eprintln!("{row}");
            return;
        }
        let t = &row["t"];
        let event = row["event"].as_str().unwrap_or("log");
        let mut line = format!("{t} {level} {event}");
        for (k, v) in row.as_object().unwrap() {
            if !matches!(k.as_str(), "level" | "event" | "t") {
                line.push_str(&format!(" {k}={v}"));
            }
        }
        eprintln!("{line}");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {#[test]fn fuzz_request(line in proptest::collection::vec(any::<u8>(),0..1024)){let _=parse_request(&line);}}
    #[test]
    fn control() {
        assert!(matches!(parse_request(b"status\n"), Ok(Request::Status)));
        assert!(
            matches!(parse_request(b"manifest-load YQ==\n"),Ok(Request::Manifest(b))if b==b"a")
        );
        for line in [
            b"manifest-load ?\n".as_slice(),
            b"status",
            b"status\nstatus\n",
        ] {
            assert!(parse_request(line).is_err())
        }
    }
    /// The trust file is the only source of roots and manifest: every
    /// accepted manifest replaces it, the next start refuses anything at or
    /// below it, rotation replaces the roots, and a damaged file stops the
    /// start.
    #[test]
    fn trust_file_across_restarts() {
        use rtsk_core::{
            id::hex,
            manifest::{Manifest, Member},
        };
        let d = tempfile::tempdir().unwrap();
        let k = |b| ed25519_dalek::SigningKey::from_bytes(&[b; 32]);
        let pk = |b| hex(k(b).verifying_key().as_bytes());
        let manifest = |serial, roots: Vec<String>| Manifest {
            v: 1,
            network: "trust".into(),
            sync: None,
            serial,
            root_keys: roots,
            nodes: vec![Member {
                key: pk(1),
                name: "n1".into(),
                tags: vec![],
                addr: vec![SocketAddr::from(([127, 0, 0, 1], 7411))],
                accept_to: vec![],
            }],
        };
        let data = d.path().join("data");
        fs::create_dir(&data).unwrap();
        let first = manifest(1, vec![pk(9)]).sign(&k(9)).unwrap();
        fs::write(
            data.join(trust::FILE),
            trust::encode(&[pk(9)], &first).unwrap(),
        )
        .unwrap();
        let key = d.path().join("node.key");
        fs::write(&key, format!("{}\n", hex(&k(1).to_bytes()))).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let c: Config = serde_json::from_value(json!({
            "key":key,"data":data,"listen":["127.0.0.1:7411"]}))
        .unwrap();
        // Serial 3 adds root 8; serial 4, signed by root 8, drops root 9.
        let added = manifest(3, vec![pk(9), pk(8)]).sign(&k(9)).unwrap();
        let rotated = manifest(4, vec![pk(8)]).sign(&k(8)).unwrap();
        let mut n = boot(&c).unwrap();
        n.load(now(), &added).unwrap();
        persist(&n, &c).unwrap();
        let mut n = boot(&c).unwrap();
        assert_eq!(n.db.manifest.serial, 3);
        // Below the floor after the restart: an older serial, and the
        // same serial with other bytes and a larger hash.
        let older = manifest(2, vec![pk(9)]).sign(&k(9)).unwrap();
        assert_eq!(n.load(now(), &older), Err(Reason::Stale));
        let mut same = manifest(3, vec![pk(9), pk(8)]);
        let mut twin = same.sign(&k(8)).unwrap();
        for i in 0..64 {
            let r = rtsk_core::record::Record::parse(&twin).unwrap();
            if r.hash > n.db.signed.hash {
                break;
            }
            same.nodes[0].tags = vec![format!("t{i}")];
            twin = same.sign(&k(8)).unwrap();
        }
        assert_eq!(n.load(now(), &twin), Err(Reason::Stale));
        n.load(now(), &rotated).unwrap();
        persist(&n, &c).unwrap();
        let (roots, raw) = trust::read(&data).unwrap();
        assert_eq!((roots, raw), (vec![pk(8)], rotated.clone()));
        // After the restart the old root signs nothing any more.
        let mut n = boot(&c).unwrap();
        let old_root = manifest(5, vec![pk(9)]).sign(&k(9)).unwrap();
        assert_eq!(n.load(now(), &old_root), Err(Reason::Root));
        assert_eq!(n.db.manifest.serial, 4);
        // A manifest that removes the node is saved; the next start fails
        // with the exit code of an excluded node.
        let mut removal = manifest(5, vec![pk(8)]);
        removal.nodes[0].key = pk(2);
        let removal = removal.sign(&k(8)).unwrap();
        n.load(now(), &removal).unwrap();
        assert!(n.excluded());
        persist(&n, &c).unwrap();
        assert_eq!(trust::read(&data).unwrap().1, removal);
        assert_eq!(boot(&c).err().unwrap(), EXCLUDED);
        assert_eq!(EXCLUDED, Reason::Excluded.as_str());
        // A damaged or missing file stops the start with a pointer to join.
        atomic(&data, trust::FILE, b"{\"roots\":").unwrap();
        assert!(boot(&c).err().unwrap().ends_with("run rtsk join"));
        fs::remove_file(data.join(trust::FILE)).unwrap();
        assert!(boot(&c).err().unwrap().ends_with("run rtsk join"));
    }
    #[test]
    fn disk_full_preserves_last_snapshot() {
        let d = tempfile::tempdir().unwrap();
        atomic(d.path(), "snapshot", b"good").unwrap();
        assert!(
            atomic_write(d.path(), "snapshot", |f| {
                f.write_all(b"partial")?;
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            })
            .is_err()
        );
        assert_eq!(fs::read(d.path().join("snapshot")).unwrap(), b"good");
        assert!(!d.path().join(".snapshot.tmp").exists());
    }
    #[test]
    fn durable() {
        let d = tempfile::tempdir().unwrap();
        atomic(d.path(), "seq", b"100\n").unwrap();
        atomic(d.path(), "seq", b"200\n").unwrap();
        assert_eq!(bound(d.path()).unwrap(), 200);
        atomic(d.path(), "seq", b"0").unwrap();
        assert!(bound(d.path()).is_err());
    }
    /// Every start draws a new seed: the first INIT of a start names a
    /// nonce no earlier start used, and the data directory holds no
    /// transport state.
    #[test]
    fn every_start_has_a_new_seed() {
        use rtsk_core::{
            id::hex,
            manifest::{Manifest, Member},
        };
        let d = tempfile::tempdir().unwrap();
        let k = |b| ed25519_dalek::SigningKey::from_bytes(&[b; 32]);
        let member = |b, port| Member {
            key: hex(k(b).verifying_key().as_bytes()),
            name: format!("n{b}"),
            tags: vec![],
            addr: vec![SocketAddr::from(([127, 0, 0, 1], port))],
            accept_to: vec![],
        };
        let m = Manifest {
            v: 1,
            network: "seed".into(),
            serial: 1,
            sync: None,
            root_keys: vec![hex(k(9).verifying_key().as_bytes())],
            nodes: vec![member(1, 7401), member(2, 7402)],
        };
        let data = d.path().join("data");
        fs::create_dir(&data).unwrap();
        let trusted = trust::encode(&m.root_keys, &m.sign(&k(9)).unwrap()).unwrap();
        fs::write(data.join(trust::FILE), trusted).unwrap();
        let key = d.path().join("node.key");
        fs::write(&key, format!("{}\n", hex(&k(1).to_bytes()))).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let c: Config = serde_json::from_value(json!({
            "key":key,"data":data,"listen":["127.0.0.1:7401"]}))
        .unwrap();
        // The nonce of the first INIT sent after a start.
        let first = || {
            let mut n = boot(&c).unwrap();
            n.tick(now());
            (n.out.iter())
                .find_map(|x| match x {
                    Command::SendUdp(_, b) if b[1] == rtsk_core::wire::INIT => {
                        Some(b[30..46].to_vec())
                    }
                    _ => None,
                })
                .unwrap()
        };
        let a = first();
        assert_ne!(a, first());
        let mut files: Vec<_> = (fs::read_dir(&data).unwrap())
            .map(|e| e.unwrap().file_name())
            .collect();
        files.sort();
        assert_eq!(files, [trust::FILE]);
    }
}
fn atomic(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    atomic_write(dir, name, |f| f.write_all(data))
}
fn atomic_write(
    dir: &Path,
    name: &str,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    if tmp.try_exists().map_err(err)? {
        fs::remove_file(&tmp).map_err(err)?
    }
    let mut f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(err)?;
    if let Err(e) = write(&mut f)
        .and_then(|_| f.sync_all())
        .and_then(|_| fs::rename(&tmp, dir.join(name)))
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{name}: {e}"));
    }
    File::open(dir).and_then(|d| d.sync_all()).map_err(err)
}
fn bound(dir: &Path) -> Result<u64> {
    let p = dir.join("seq");
    if !p.try_exists().map_err(err)? {
        return Ok(0);
    }
    std::str::from_utf8(&keys::limited(&p, 21)?)
        .ok()
        .and_then(|s| s.trim_end().parse().ok())
        .filter(|v| *v > 0)
        .ok_or_else(|| "invalid sequence file".into())
}
/// Replace the trust file with the accepted manifest; its roots become the
/// trusted ones.
fn persist(node: &Node, c: &Config) -> Result<()> {
    let bytes = trust::encode(&node.db.manifest.root_keys, &node.db.signed.raw)?;
    atomic(&c.data, trust::FILE, &bytes)
}
enum Request {
    Status,
    Manifest(Vec<u8>),
}
/// A request and where its answer goes, with a signal once it is written.
type Control = (Request, oneshot::Sender<(String, oneshot::Sender<()>)>);
const LINE: usize = SIGNED_MAX.div_ceil(3) * 4 + 15;
fn parse_request(line: &[u8]) -> Result<Request> {
    if line.len() > LINE {
        return Err("request too large".into());
    }
    if line == b"status\n" {
        return Ok(Request::Status);
    }
    let b = line
        .strip_prefix(b"manifest-load ")
        .and_then(|s| s.strip_suffix(b"\n"))
        .ok_or("invalid request")?;
    let bytes = STANDARD.decode(b).map_err(err)?;
    if bytes.len() > SIGNED_MAX || bytes.is_empty() {
        return Err("invalid manifest length".into());
    }
    Ok(Request::Manifest(bytes))
}
async fn handle(mut stream: UnixStream, tx: mpsc::Sender<Control>) -> Result<()> {
    let mut line = vec![];
    BufReader::new((&mut stream).take(LINE as u64 + 1))
        .read_until(b'\n', &mut line)
        .await
        .map_err(err)?;
    let reply = match parse_request(&line) {
        Ok(req) => {
            let (send, recv) = oneshot::channel();
            tx.send((req, send)).await.map_err(err)?;
            let (reply, written) = recv.await.map_err(err)?;
            let result = stream.write_all(format!("{reply}\n").as_bytes()).await;
            let _ = written.send(());
            return result.map_err(err);
        }
        Err(e) => format!("err {e}"),
    };
    stream
        .write_all(format!("{reply}\n").as_bytes())
        .await
        .map_err(err)
}
fn listen_control(dir: &Path) -> Result<mpsc::Receiver<Control>> {
    let p = dir.join("control.sock");
    if let Ok(meta) = fs::symlink_metadata(&p) {
        if !meta.file_type().is_socket() {
            return Err("control.sock is not a socket".into());
        }
        fs::remove_file(&p).map_err(err)?;
    }
    let listener = UnixListener::bind(&p).map_err(err)?;
    use std::os::unix::fs::MetadataExt;
    let owner = fs::symlink_metadata(&p).map_err(err)?.uid();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).map_err(err)?;
    let (tx, rx) = mpsc::channel(16);
    let slots = Arc::new(Semaphore::new(16));
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((s, _)) => {
                    if !s.peer_cred().is_ok_and(|cred| cred.uid() == owner) {
                        continue;
                    }
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let _p = permit;
                        let _ = timeout(Duration::from_secs(10), handle(s, tx)).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    });
    Ok(rx)
}
sockopt_impl!(
    /// The don't-fragment policy of IPv4 datagrams; nix has no setter.
    IpMtuDiscover,
    SetOnly,
    libc::IPPROTO_IP,
    libc::IP_MTU_DISCOVER,
    libc::c_int
);
sockopt_impl!(
    /// The path MTU of a connected IPv6 socket; nix has no getter.
    Ipv6Mtu,
    GetOnly,
    libc::IPPROTO_IPV6,
    libc::IPV6_MTU,
    libc::c_int
);
struct Port {
    addr: SocketAddr,
    dual: bool,
    socket: Arc<UdpSocket>,
}
type Datagram = (SocketAddr, Vec<u8>);
/// Bytes of received datagrams waiting for the core, at most INPUT_BYTES:
/// datagrams up to MTU_MAX are accepted.
#[derive(Default)]
struct Inbox {
    bytes: std::sync::atomic::AtomicUsize,
    dropped: std::sync::atomic::AtomicU64,
}
fn bind(c: &Config, tx: mpsc::Sender<Datagram>, inbox: Arc<Inbox>) -> Result<Vec<Port>> {
    use std::sync::atomic::Ordering::Relaxed;
    let mut out = vec![];
    for &addr in &c.listen {
        let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
            .map_err(err)?;
        let dual = c.dual_stack(addr);
        if addr.is_ipv6() {
            s.set_only_v6(!dual).map_err(err)?;
            setsockopt(&s, sockopt::Ipv6DontFrag, &true).map_err(err)?
        }
        if addr.is_ipv4() || dual {
            setsockopt(&s, IpMtuDiscover, &libc::IP_PMTUDISC_DO).map_err(err)?
        }
        s.set_nonblocking(true).map_err(err)?;
        s.bind(&addr.into()).map_err(err)?;
        let socket = Arc::new(UdpSocket::from_std(s.into()).map_err(err)?);
        out.push(Port {
            socket: socket.clone(),
            addr,
            dual,
        });
        let tx = tx.clone();
        let inbox = inbox.clone();
        let mut bytes = vec![0; MTU_MAX + 1];
        tokio::spawn(async move {
            loop {
                match socket.recv_from(&mut bytes).await {
                    Ok((n, mut src)) => {
                        src.set_ip(src.ip().to_canonical());
                        if inbox.bytes.load(Relaxed) + n > INPUT_BYTES {
                            inbox.dropped.fetch_add(1, Relaxed);
                            continue;
                        }
                        inbox.bytes.fetch_add(n, Relaxed);
                        if tx.send((src, bytes[..n].into())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        });
    }
    Ok(out)
}
/// What the kernel picks for a peer address: the source address and the
/// MTU of the route, as the largest UDP payload within MTU_MIN..=MTU_MAX.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Route {
    source: Option<IpAddr>,
    mtu: usize,
    used: bool,
}
/// Addresses the route cache keeps; past it one is forgotten for each new.
const ROUTES_MAX: usize = 4096;
/// The route cache: one probe per address, not per datagram. The core asks
/// for the MTU of an address once; every ADDR_CHECK the addresses used
/// since the previous check are probed again and the others forgotten; an
/// EMSGSIZE probes its address at once. Every probe result goes to the core.
#[derive(Default)]
struct Routes {
    map: HashMap<SocketAddr, Route>,
    probes: u64,
    /// The largest MTU in the map, kept for the credit of every event.
    largest: usize,
}
impl Routes {
    /// The route to `to`, with whether it was probed now.
    fn get(&mut self, to: SocketAddr) -> (Route, bool) {
        if let Some(r) = self.map.get_mut(&to) {
            r.used = true;
            return (*r, false);
        }
        if self.map.len() >= ROUTES_MAX {
            // Addresses unused since the last check go first.
            let k = (self.map.iter().find(|(_, r)| !r.used))
                .or(self.map.iter().next())
                .map(|(k, _)| *k);
            self.map.remove(&k.unwrap());
            self.measure();
        }
        let r = self.probe(to);
        self.map.insert(to, Route { used: true, ..r });
        self.largest = self.largest.max(r.mtu);
        (r, true)
    }
    fn probe(&mut self, to: SocketAddr) -> Route {
        self.probes += 1;
        let (source, mtu) = probe(to).map_or((None, MTU_MIN), |(s, m)| (Some(s), m));
        Route {
            source,
            mtu,
            used: false,
        }
    }
    /// The route to `to` probed again: a send failed with EMSGSIZE.
    fn again(&mut self, to: SocketAddr) -> usize {
        let r = self.probe(to);
        self.map.insert(to, Route { used: true, ..r });
        self.measure();
        r.mtu
    }
    fn measure(&mut self) {
        self.largest = (self.map.values().map(|r| r.mtu)).max().unwrap_or(0)
    }
    /// Every ADDR_CHECK: forget the addresses unused since the previous
    /// check, probe the others again and return those whose MTU changed.
    fn refresh(&mut self) -> Vec<(SocketAddr, usize)> {
        self.map.retain(|_, r| r.used);
        let mut changed = vec![];
        for to in self.map.keys().copied().collect::<Vec<_>>() {
            let r = self.probe(to);
            if self.map.insert(to, r).is_some_and(|old| old.mtu != r.mtu) {
                changed.push((to, r.mtu))
            }
        }
        self.measure();
        changed
    }
    /// The largest route MTU in use: peers on symmetric routes send at most
    /// this, so it divides the free input bytes into credit.
    fn largest(&self) -> usize {
        self.largest.max(MTU_MIN)
    }
}
/// A UDP connect asks the kernel for the route without transmitting: the
/// source it picks and the path MTU (IP_MTU, IPV6_MTU) less the IP and UDP
/// headers, clamped to MTU_MIN..=MTU_MAX.
fn probe(to: SocketAddr) -> io::Result<(IpAddr, usize)> {
    let s = Socket::new(Domain::for_address(to), Type::DGRAM, Some(Protocol::UDP))?;
    s.connect(&to.into())?;
    let source = (s.local_addr()?.as_socket())
        .ok_or(io::ErrorKind::AddrNotAvailable)?
        .ip();
    let (mtu, headers) = if to.is_ipv4() {
        (getsockopt(&s, sockopt::IpMtu)?, 20 + 8)
    } else {
        (getsockopt(&s, Ipv6Mtu)?, 40 + 8)
    };
    let mtu = usize::try_from(mtu).unwrap_or(0).saturating_sub(headers);
    Ok((source, mtu.clamp(MTU_MIN, MTU_MAX)))
}
/// Send `data` to `to` on the route of the cache. Returns the route MTU
/// for the core when it was probed now: a new address, or EMSGSIZE.
async fn transmit(
    routes: &mut Routes,
    ports: &[Port],
    to: SocketAddr,
    data: &[u8],
) -> (io::Result<()>, Option<usize>) {
    let (route, fresh) = routes.get(to);
    let result = send(ports, route.source, to, data).await;
    if result
        .as_ref()
        .is_err_and(|e| e.raw_os_error() == Some(libc::EMSGSIZE))
    {
        return (result, Some(routes.again(to)));
    }
    (result, fresh.then_some(route.mtu))
}
/// Send from the listener of the route's source address; any listener of
/// the family when only one fits.
async fn send(
    ports: &[Port],
    source: Option<IpAddr>,
    target: SocketAddr,
    data: &[u8],
) -> io::Result<()> {
    let candidates = ports
        .iter()
        .filter(|p| p.addr.is_ipv4() == target.is_ipv4() || p.dual);
    let source = source.filter(|_| candidates.clone().nth(1).is_some());
    let mut last = io::ErrorKind::AddrNotAvailable.into();
    for priority in 0..3 {
        for p in candidates.clone() {
            let rank = if source.is_none() || Some(p.addr.ip()) == source {
                0
            } else if p.addr.ip().is_unspecified() {
                1
            } else {
                2
            };
            if rank != priority {
                continue;
            }
            let mut dst = target;
            if p.dual
                && let IpAddr::V4(v) = target.ip()
            {
                dst.set_ip(v.to_ipv6_mapped().into())
            }
            match p.socket.send_to(data, dst).await {
                Ok(_) => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::AddrNotAvailable
                            | io::ErrorKind::NetworkUnreachable
                            | io::ErrorKind::HostUnreachable
                    ) =>
                {
                    last = e
                }
                Err(e) => return Err(e),
            }
        }
    }
    Err(last)
}

#[tokio::test]
async fn udp_source_follows_route_instead_of_listener_order() {
    let config: Config = serde_json::from_value(json!({
        "listen":["127.0.0.2:0","127.0.0.1:0"]
    }))
    .unwrap();
    let (tx, _rx) = mpsc::channel(1);
    let ports = bind(&config, tx, Default::default()).unwrap();
    let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut routes = Routes::default();
    let (sent, _) = transmit(&mut routes, &ports, remote.local_addr().unwrap(), b"ping").await;
    sent.unwrap();
    let mut buf = [0; 4];
    let (_, from) = timeout(Duration::from_secs(2), remote.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, ports[1].socket.local_addr().unwrap());
}

fn names(n: &Node, m: &mut mqtt::Server) {
    let members = n.db.members.clone();
    m.names(
        members
            .iter()
            .map(|(id, x)| (x.name.clone(), *id))
            .collect(),
        Box::new(move |a, p| accepts(&members, a, p)),
    );
    m.prune(|id, path| {
        n.db.get(id, path).is_some() || path == "_manifest" && id == n.db.signed.author
    });
    m.store(&n.db.signed);
}
async fn flush(
    n: &mut Node,
    c: &Config,
    m: &mut mqtt::Server,
    ports: &[Port],
    routes: &mut Routes,
) -> Result<()> {
    while !n.out.is_empty() {
        for cmd in std::mem::take(&mut n.out) {
            match cmd {
                Command::ReserveSeq(bound) => {
                    atomic(&c.data, "seq", format!("{bound}\n").as_bytes())?;
                    n.reserved(now(), bound);
                }
                Command::SendUdp(addr, bytes) => {
                    let (result, mtu) = transmit(routes, ports, addr, &bytes).await;
                    if let Some(mtu) = mtu {
                        n.route_mtu(now(), addr, mtu)
                    }
                    if let Err(e) = result {
                        if e.raw_os_error() == Some(libc::EMSGSIZE) {
                            *n.diag.entry("emsgsize".into()).or_default() += 1
                        }
                        c.log
                            .write("debug", json!({"event":"send","peer":addr,"reason":err(e)}))
                    }
                }
                Command::Probe(addr) => {
                    let mtu = routes.get(addr).0.mtu;
                    n.route_mtu(now(), addr, mtu)
                }
                Command::SaveManifest(_) => {
                    persist(n, c)?;
                    names(n, m)
                }
                Command::Deliver(r) => m.store(&r),
                Command::Log(row) => {
                    let level = match row["event"].as_str() {
                        Some("manifest") => "info",
                        Some("clone" | "snapshot_error") => "error",
                        _ => row["level"].as_str().unwrap_or("debug"),
                    }
                    .to_string();
                    c.log.write(&level, row)
                }
            }
        }
    }
    Ok(())
}
fn boot(c: &Config) -> Result<Node> {
    let (roots, manifest) = trust::read(&c.data)?;
    let cfg = CoreConfig {
        key: keys::read(&c.key)?,
        roots,
        // Session nonces of this run: nothing of an earlier one is valid.
        seed: keys::random()?,
        addrs: c.addrs()?,
        bootstrap: c.bootstrap.clone(),
        debug: c.log.level == "debug",
        floor: rtsk_node::build_time(),
    };
    let snapshot = match File::open(c.data.join("snapshot")) {
        Ok(f) => Some(io::BufReader::new(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("snapshot: {e}")),
    };
    Node::start_stream(cfg, &manifest, snapshot, bound(&c.data)?, now()).map_err(err)
}
type Writer = tokio::task::JoinHandle<Result<(u64, u64)>>;
fn save(c: &Config, n: &Node) -> Writer {
    let start = Instant::now();
    let view = n.db.snapshot_view();
    let dir = c.data.clone();
    tokio::task::spawn_blocking(move || {
        atomic_write(&dir, "snapshot", |file| {
            let mut out = io::BufWriter::new(file);
            view.encode(&mut out)?;
            out.flush()
        })?;
        Ok((wall_ms(), start.elapsed().as_millis() as u64))
    })
}
async fn saved(writer: Writer) -> Result<(u64, u64)> {
    writer.await.map_err(err)?
}
fn local_status(n: &Node, busy: bool, last: Option<(u64, u64)>, failures: u64) -> Value {
    use rtsk_core::id::hex;
    let mut v = n.status(now());
    v["id"] = hex(&n.db.own).into();
    // The root of the hash tree: equal on nodes whose trees are equal.
    v["summary"] = hex(&n.tree_root()).into();
    v["synced"] = n.synced().into();
    v["resources"] = json!({"udp_queued":INPUT_QUEUE.saturating_sub(n.input_free),
        "outgoing":n.queue_len(),"assembly_bytes":n.assembly_bytes()});
    if let Ok(proc) = fs::read_to_string("/proc/self/status") {
        for (label, name) in [
            ("VmRSS:", "rss_kib"),
            ("VmHWM:", "peak_rss_kib"),
            ("VmSwap:", "swap_kib"),
        ] {
            if let Some(kib) = proc
                .lines()
                .find_map(|l| l.strip_prefix(label))
                .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
            {
                v["resources"][name] = kib.into();
            }
        }
    }
    v["snapshot"] = json!({"writing":busy,"last_success_ms":last.map(|v|v.0),
        "duration_ms":last.map(|v|v.1),"failures":failures});
    v["revision"] = json!(option_env!("RTSK_REVISION"));
    v["clock"] = if n.clock_behind(now()) {
        "behind"
    } else {
        "ok"
    }
    .into();
    v
}
async fn main_loop(c: Config) -> Result<()> {
    fs::create_dir_all(&c.data).map_err(err)?;
    let lock = File::open(&c.data).map_err(err)?;
    lock.try_lock()
        .map_err(|e| format!("data directory lock: {e}"))?;
    let mut stop = signal(SignalKind::terminate()).map_err(err)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(err)?;
    let mut n = boot(&c)?;
    if c.mqtt.users.is_empty() {
        c.log
            .write("warn", json!({"event":"mqtt","reason":"no users"}))
    }
    let (tx, mut udp) = mpsc::channel(INPUT_QUEUE);
    let inbox = Arc::new(Inbox::default());
    let mut routes = Routes::default();
    let ports = bind(&c, tx, inbox.clone())?;
    let mut control = listen_control(&c.data)?;
    let mut m = mqtt::start(c.mqtt.clone(), n.db.own).await?;
    names(&n, &mut m);
    for r in n.db.records.values() {
        m.store(r)
    }
    flush(&mut n, &c, &mut m, &ports, &mut routes).await?;
    let mut tick = interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut addr_due = Instant::now() + Duration::from_millis(ADDR_CHECK);
    let mut prune_due = Instant::now() + Duration::from_millis(GC_PERIOD);
    let mut due = Instant::now() + c.snapshot_period;
    let mut writer: Option<Writer> = None;
    let mut last_snapshot = None;
    let mut failures = 0;
    enum Event {
        Tick,
        Udp(Datagram),
        Control(Control),
        Publish(mqtt::Request),
    }
    loop {
        let event = tokio::select! {
            _ = stop.recv() => break,
            _ = interrupt.recv() => break,
            _ = tick.tick() => Event::Tick,
            Some(datagram) = udp.recv() => Event::Udp(datagram),
            Some(request) = control.recv() => Event::Control(request),
            Some(publication) = m.rx.recv() => Event::Publish(publication),
        };
        let queued = inbox.bytes.load(std::sync::atomic::Ordering::Relaxed);
        n.input_free = INPUT_QUEUE
            .saturating_sub(udp.len())
            .min(INPUT_BYTES.saturating_sub(queued) / routes.largest());
        match event {
            Event::Tick => {
                m.diag(&mut n.diag);
                if let Some(filters) = m.filters() {
                    n.subscriptions(now(), filters)
                }
                let dropped = inbox.dropped.load(std::sync::atomic::Ordering::Relaxed);
                if dropped > 0 {
                    n.diag.insert("drop.input".into(), dropped);
                }
                n.tick(now());
                let t = Instant::now();
                if t >= addr_due {
                    addr_due = t + Duration::from_millis(ADDR_CHECK);
                    match c.addrs() {
                        Ok(v) => n.addrs(now(), v),
                        Err(e) => c.log.write("warn", json!({"event":"addrs","reason":e})),
                    }
                    for (to, mtu) in routes.refresh() {
                        n.route_mtu(now(), to, mtu)
                    }
                }
                if t >= prune_due {
                    prune_due = t + Duration::from_millis(GC_PERIOD);
                    m.prune(|id, p| {
                        n.db.get(id, p).is_some() || p == "_manifest" && id == n.db.signed.author
                    })
                }
                if let Some(w) = writer.take_if(|w| w.is_finished()) {
                    match saved(w).await {
                        Ok(metrics) => last_snapshot = Some(metrics),
                        Err(e) => {
                            failures += 1;
                            c.log.write("error", json!({"event":"snapshot","reason":e}));
                        }
                    }
                }
                if t >= due && writer.is_none() {
                    writer = Some(save(&c, &n));
                    due = t + c.snapshot_period
                }
            }
            Event::Udp((src, data)) => {
                inbox
                    .bytes
                    .fetch_sub(data.len(), std::sync::atomic::Ordering::Relaxed);
                n.udp(now(), src, &data)
            }
            Event::Control((req, reply)) => {
                let answer = match req {
                    Request::Status => format!(
                        "ok {}",
                        local_status(&n, writer.is_some(), last_snapshot, failures)
                    ),
                    Request::Manifest(b) => match n.load(now(), &b) {
                        Ok(()) => "ok".into(),
                        Err(e) => format!("err {e}"),
                    },
                };
                flush(&mut n, &c, &mut m, &ports, &mut routes).await?;
                let (written, done) = oneshot::channel();
                let _ = reply.send((answer, written));
                if n.excluded() {
                    // The answer reaches `rtsk manifest load` before the stop.
                    let _ = timeout(Duration::from_secs(1), done).await;
                    break;
                }
                continue;
            }
            Event::Publish(req) => {
                m.origin(req.origin);
                let code = match n.publish(
                    now(),
                    req.target,
                    &req.path,
                    &req.value,
                    &req.props,
                    req.retain,
                    req.ttl,
                ) {
                    Ok(()) => 0,
                    Err(Reason::Member | Reason::Acl) => 0x87,
                    Err(Reason::Format) => 0x90,
                    Err(Reason::Quota) => 0x97,
                    // An immediately expired value never enters the replicated state.
                    Err(Reason::Expired) => 0,
                    Err(_) => 0x80,
                };
                c.log.write(
                    "debug",
                    json!({"event":"mqtt","path":req.path,"reason":code}),
                );
                flush(&mut n, &c, &mut m, &ports, &mut routes).await?;
                m.origin(0);
                let _ = req.reply.send(code);
                continue;
            }
        }
        flush(&mut n, &c, &mut m, &ports, &mut routes).await?;
        if n.excluded() {
            break;
        }
    }
    drop(m);
    let _ = fs::remove_file(c.data.join("control.sock"));
    timeout(Duration::from_secs(25), async {
        if let Some(w) = writer
            && let Err(e) = saved(w).await
        {
            c.log.write("error", json!({"event":"snapshot","reason":e}))
        }
        // An excluded node keeps its last snapshot with its own records,
        // for a readmission by `rtsk join`.
        if n.excluded() {
            return Ok(());
        }
        saved(save(&c, &n)).await.map(|_| ())
    })
    .await
    .map_err(|_| "snapshot shutdown timeout")??;
    if n.excluded() {
        return Err(EXCLUDED.into());
    }
    Ok(())
}
/// The error, and exit code 3, of a node that a manifest removed.
pub const EXCLUDED: &str = "not a member, run rtsk join";
pub fn run(c: Config) -> Result<()> {
    std::panic::set_hook(Box::new(|info| {
        eprintln!(
            "{}",
            json!({"t":wall_ms(),"level":"error","event":"panic","location":info.location().map(|x|x.to_string())})
        );
        std::process::abort()
    }));
    // One thread runs the core, sockets and MQTT; Argon2 checks and
    // snapshots run on the blocking pool.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(err)?;
    let result = rt.block_on(main_loop(c));
    rt.shutdown_timeout(Duration::from_millis(100));
    result
}

#[cfg(test)]
mod sockets {
    use super::*;
    /// The kernel's route: loopback has an MTU of 65536, above MTU_MAX.
    #[test]
    fn a_probe_reads_the_route() {
        for (to, source) in [("127.0.0.1:9", "127.0.0.1"), ("[::1]:9", "::1")] {
            let (ip, mtu) = probe(to.parse().unwrap()).unwrap();
            assert_eq!((ip, mtu), (source.parse().unwrap(), MTU_MAX));
        }
    }
    /// One probe per address, not per datagram; every ADDR_CHECK the used
    /// addresses are probed again and the unused forgotten.
    #[test]
    fn one_probe_per_address() {
        let mut r = Routes::default();
        let (a, b) = (
            "127.0.0.1:9".parse().unwrap(),
            "127.0.0.2:9".parse().unwrap(),
        );
        assert!(r.get(a).1);
        for _ in 0..3 {
            assert_eq!(
                r.get(a),
                (
                    Route {
                        source: Some(a.ip()),
                        mtu: MTU_MAX,
                        used: true
                    },
                    false
                )
            );
        }
        r.get(b);
        assert_eq!(r.probes, 2);
        assert_eq!(r.largest(), MTU_MAX);
        // Nothing changed: no event for the core.
        assert!(r.refresh().is_empty());
        assert_eq!(r.probes, 4);
        r.get(a);
        r.refresh();
        assert_eq!((r.probes, r.map.len()), (5, 1));
        assert!(!r.get(a).1 && r.get(b).1);
        // A changed MTU goes to the core.
        r.map.get_mut(&a).unwrap().mtu = 1200;
        assert_eq!(r.refresh(), [(a, MTU_MAX)]);
    }
    /// A send that fails with EMSGSIZE probes its address again and gives
    /// the core the route MTU; a new address gives it once.
    #[tokio::test]
    async fn emsgsize_probes_again() {
        let config: Config = serde_json::from_value(json!({"listen":["127.0.0.1:0"]})).unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let ports = bind(&config, tx, Default::default()).unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = remote.local_addr().unwrap();
        let mut r = Routes::default();
        let (sent, mtu) = transmit(&mut r, &ports, to, b"ping").await;
        assert!(sent.is_ok() && mtu == Some(MTU_MAX));
        let (sent, mtu) = transmit(&mut r, &ports, to, b"ping").await;
        assert!(sent.is_ok() && mtu.is_none() && r.probes == 1);
        // Above the largest IPv4 UDP payload.
        let (sent, mtu) = transmit(&mut r, &ports, to, &[0; 65508]).await;
        assert_eq!(sent.unwrap_err().raw_os_error(), Some(libc::EMSGSIZE));
        assert_eq!((mtu, r.probes), (Some(MTU_MAX), 2));
    }
    #[tokio::test]
    async fn dual_stack_round_trip() {
        let config: Config = serde_json::from_value(json!({"listen":["[::]:0"]})).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let ports = bind(&config, tx, Default::default()).unwrap();
        let port = ports[0].socket.local_addr().unwrap().port();
        for host in ["127.0.0.1", "::1"] {
            let ip: IpAddr = host.parse().unwrap();
            let remote = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
            remote
                .send_to(b"ping", SocketAddr::new(ip, port))
                .await
                .unwrap();
            let (src, data) = timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(src, remote.local_addr().unwrap());
            assert_eq!(data, b"ping");
            send(&ports, None, src, b"pong").await.unwrap();
            let mut buf = [0; 4];
            let n = timeout(Duration::from_secs(2), remote.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"pong");
        }
    }
}
