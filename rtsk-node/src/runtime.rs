//! Single owner of the core. All durable sequence grants are synced before use.
use crate::{
    admin::SIGNED_MAX,
    config::{Config, Log},
    keys, mqtt,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use nix::libc;
use rtsk_core::{
    consts::*,
    node::{Command, Config as CoreConfig, Node},
};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    fs::{self, File},
    io,
    net::{IpAddr, SocketAddr},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, PermissionsExt},
    },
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
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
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
        if row.get("t").is_none() {
            row["t"] = now().into();
        }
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
    #[test]
    fn durable() {
        let d = tempfile::tempdir().unwrap();
        atomic(d.path(), "seq", b"100\n").unwrap();
        atomic(d.path(), "seq", b"200\n").unwrap();
        assert_eq!(bound(d.path()).unwrap(), 200);
        atomic(d.path(), "seq", b"0").unwrap();
        assert!(bound(d.path()).is_err());
    }
}
fn atomic(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    if tmp.try_exists().map_err(err)? {
        fs::remove_file(&tmp).map_err(err)?
    }
    keys::create(&tmp, data)?;
    fs::rename(tmp, dir.join(name)).map_err(err)?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(err)
}
fn optional(dir: &Path, name: &str, limit: usize) -> Result<Vec<u8>> {
    let path = dir.join(name);
    if !path.try_exists().map_err(err)? {
        return Ok(vec![]);
    }
    keys::limited(&path, limit)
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
const ROOTS: &str = "trusted-roots.json";
fn persist(node: &Node, c: &Config) -> Result<()> {
    atomic(&c.data, "manifest", &node.db.signed.raw)?;
    atomic(
        &c.data,
        ROOTS,
        &serde_json::to_vec(&node.db.manifest.root_keys).map_err(err)?,
    )
}
enum Request {
    Status,
    Manifest(Vec<u8>),
}
type Control = (Request, oneshot::Sender<String>);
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
            recv.await.map_err(err)?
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
fn option(socket: &Socket, level: i32, opt: i32, value: i32) -> Result<()> {
    // SAFETY: the descriptor remains open and value is a live Linux int.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            opt,
            (&value as *const i32).cast(),
            size_of::<i32>() as _,
        )
    };
    if rc < 0 {
        return Err(err(io::Error::last_os_error()));
    }
    Ok(())
}
struct Port {
    addr: SocketAddr,
    dual: bool,
    socket: Arc<UdpSocket>,
}
type Datagram = (SocketAddr, Vec<u8>);
fn bind(c: &Config, tx: mpsc::Sender<Datagram>) -> Result<Vec<Port>> {
    let mut out = vec![];
    for &addr in &c.listen {
        let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
            .map_err(err)?;
        let dual = addr.is_ipv6()
            && addr.ip().is_unspecified()
            && !c
                .listen
                .iter()
                .any(|a| a.is_ipv4() && a.port() == addr.port());
        if addr.is_ipv6() {
            s.set_only_v6(!dual).map_err(err)?;
            option(&s, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1)?
        }
        if addr.is_ipv4() || dual {
            option(
                &s,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_DO,
            )?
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
        let mut bytes = vec![0; c.mtu + 1];
        tokio::spawn(async move {
            loop {
                match socket.recv_from(&mut bytes).await {
                    Ok((n, mut src)) => {
                        src.set_ip(src.ip().to_canonical());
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
async fn send(ports: &[Port], mut target: SocketAddr, data: &[u8]) -> io::Result<()> {
    let port = ports
        .iter()
        .find(|p| p.addr.is_ipv4() == target.is_ipv4())
        .or_else(|| ports.iter().find(|p| p.dual))
        .ok_or(io::ErrorKind::AddrNotAvailable)?;
    if port.dual
        && let IpAddr::V4(v) = target.ip()
    {
        target.set_ip(v.to_ipv6_mapped().into())
    }
    port.socket.send_to(data, target).await.map(|_| ())
}
fn names(n: &Node, m: &mut mqtt::Server) {
    m.names(
        n.db.members
            .iter()
            .map(|(id, x)| (x.name.clone(), *id))
            .collect(),
    );
    m.prune(|id, path| {
        n.db.get(id, path).is_some() || path == "_manifest" && id == n.db.signed.author
    });
    m.store(&n.db.signed);
}
async fn flush(n: &mut Node, c: &Config, m: &mut mqtt::Server, ports: &[Port]) -> Result<()> {
    while !n.out.is_empty() {
        for cmd in std::mem::take(&mut n.out) {
            match cmd {
                Command::ReserveSeq(bound) => {
                    atomic(&c.data, "seq", format!("{bound}\n").as_bytes())?;
                    n.reserved(now(), bound);
                }
                Command::SendUdp(addr, bytes) => {
                    if let Err(e) = send(ports, addr, &bytes).await {
                        if e.raw_os_error() == Some(libc::EMSGSIZE) {
                            *n.diag.entry("emsgsize".into()).or_default() += 1
                        }
                        c.log
                            .write("debug", json!({"event":"send","peer":addr,"reason":err(e)}))
                    }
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
    let roots_path = c.data.join(ROOTS);
    let roots = if roots_path.try_exists().map_err(err)? {
        let r: Vec<String> =
            serde_json::from_slice(&keys::limited(&roots_path, 1024)?).map_err(err)?;
        if !(1..=8).contains(&r.len()) || r.iter().any(|x| rtsk_core::id::unhex::<32>(x).is_err()) {
            return Err("invalid trusted roots".into());
        }
        r
    } else {
        c.root_keys.clone()
    };
    let cfg = CoreConfig {
        key: keys::read(&c.key)?,
        roots,
        mtu: c.mtu,
        epoch: u32::from_be_bytes(keys::random()?),
        addrs: c.addrs()?,
        bootstrap: c.bootstrap.clone(),
        prefer: c.prefer.clone(),
    };
    let manifest = optional(&c.data, "manifest", SIGNED_MAX)?;
    let snapshot = optional(&c.data, "snapshot", 250 * QUOTA_BYTES + 64 * 1024 * 1024)
        .unwrap_or_else(|e| {
            c.log.write("error", json!({"event":"snapshot","reason":e}));
            vec![]
        });
    if snapshot.is_empty() && manifest.is_empty() {
        return Err("no manifest, run rtsk join".into());
    }
    let n = Node::start(cfg, &manifest, &snapshot, bound(&c.data)?, now()).map_err(err)?;
    persist(&n, c)?;
    Ok(n)
}
type Writer = tokio::task::JoinHandle<Result<()>>;
fn save(c: &Config, n: &Node) -> Writer {
    let bytes = n.snapshot();
    let dir = c.data.clone();
    tokio::task::spawn_blocking(move || atomic(&dir, "snapshot", &bytes))
}
async fn saved(writer: Writer) -> Result<()> {
    writer.await.map_err(err)?
}
async fn main_loop(c: Config) -> Result<()> {
    fs::create_dir_all(&c.data).map_err(err)?;
    let lock = File::open(&c.data).map_err(err)?;
    lock.try_lock()
        .map_err(|e| format!("data directory lock: {e}"))?;
    let mut stop = signal(SignalKind::terminate()).map_err(err)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(err)?;
    let mut n = boot(&c)?;
    if c.plain_network {
        c.log.write(
            "warn",
            json!({"event":"plain_network","reason":"test mode"}),
        )
    }
    if c.mqtt.users.is_empty() {
        c.log
            .write("warn", json!({"event":"mqtt","reason":"no users"}))
    }
    let (tx, mut udp) = mpsc::channel(INPUT_QUEUE);
    let ports = bind(&c, tx)?;
    let mut control = listen_control(&c.data)?;
    let mut m = mqtt::start(c.mqtt.clone(), n.db.own).await?;
    names(&n, &mut m);
    for r in n.db.records.values() {
        m.store(r)
    }
    flush(&mut n, &c, &mut m, &ports).await?;
    let mut tick = interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut addr_due = Instant::now() + Duration::from_millis(ADDR_CHECK);
    let mut prune_due = Instant::now() + Duration::from_millis(GC_PERIOD);
    let mut due = Instant::now() + c.snapshot_period;
    let mut writer: Option<Writer> = None;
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
        n.input_free = INPUT_QUEUE.saturating_sub(udp.len());
        match event {
            Event::Tick => {
                m.diag(&mut n.diag);
                n.tick(now());
                let t = Instant::now();
                if t >= addr_due {
                    addr_due = t + Duration::from_millis(ADDR_CHECK);
                    match c.addrs() {
                        Ok(v) => n.addrs(now(), v),
                        Err(e) => c.log.write("warn", json!({"event":"addrs","reason":e})),
                    }
                }
                if t >= prune_due {
                    prune_due = t + Duration::from_millis(GC_PERIOD);
                    m.prune(|id, p| {
                        n.db.get(id, p).is_some() || p == "_manifest" && id == n.db.signed.author
                    })
                }
                if writer.as_ref().is_some_and(Writer::is_finished)
                    && let Err(e) = saved(writer.take().unwrap()).await
                {
                    c.log.write("error", json!({"event":"snapshot","reason":e}))
                }
                if t >= due && writer.is_none() {
                    writer = Some(save(&c, &n));
                    due = t + c.snapshot_period
                }
            }
            Event::Udp((src, data)) => n.udp(now(), src, &data),
            Event::Control((req, reply)) => {
                let answer = match req {
                    Request::Status => format!("ok {}", n.status(now())),
                    Request::Manifest(b) => match n.load(now(), &b) {
                        Ok(()) => "ok".into(),
                        Err(e) => format!("err {e}"),
                    },
                };
                flush(&mut n, &c, &mut m, &ports).await?;
                let _ = reply.send(answer);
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
                    Err("member") => 0x87,
                    Err("format") => 0x90,
                    Err("quota") => 0x97,
                    Err(_) => 0x80,
                };
                c.log.write(
                    "debug",
                    json!({"event":"mqtt","path":req.path,"reason":code}),
                );
                flush(&mut n, &c, &mut m, &ports).await?;
                m.origin(0);
                let _ = req.reply.send(code);
                continue;
            }
        }
        flush(&mut n, &c, &mut m, &ports).await?;
    }
    drop(m);
    let _ = fs::remove_file(c.data.join("control.sock"));
    timeout(Duration::from_secs(25), async {
        if let Some(w) = writer
            && let Err(e) = saved(w).await
        {
            c.log.write("error", json!({"event":"snapshot","reason":e}))
        }
        saved(save(&c, &n)).await
    })
    .await
    .map_err(|_| "snapshot shutdown timeout")?
}
pub fn run(c: Config) -> Result<()> {
    std::panic::set_hook(Box::new(|info| {
        eprintln!(
            "{}",
            json!({"t":now(),"level":"error","event":"panic","location":info.location().map(|x|x.to_string())})
        );
        std::process::abort()
    }));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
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
    #[tokio::test]
    async fn dual_stack_round_trip() {
        let config: Config =
            serde_json::from_value(json!({"root_keys":[],"listen":["[::]:0"]})).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let ports = bind(&config, tx).unwrap();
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
            send(&ports, src, b"pong").await.unwrap();
            let mut buf = [0; 4];
            let n = timeout(Duration::from_secs(2), remote.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"pong");
        }
    }
}
