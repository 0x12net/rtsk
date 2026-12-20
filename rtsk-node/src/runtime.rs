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
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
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
        // Opt-in stand tracing avoids per-datagram debug output during bulk transfers.
        static TRACE_STORES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if row["event"] == "store"
            && *TRACE_STORES.get_or_init(|| std::env::var_os("RTSK_TRACE_STORES").is_some())
        {
            eprintln!("{row}");
            return;
        }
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
/// Bytes of received datagrams waiting for the core. Datagrams up to
/// MTU_MAX are accepted, so the queue is bounded by INPUT_QUEUE datagrams of
/// the own MTU in bytes as well (D-14).
#[derive(Default)]
struct Inbox {
    bytes: std::sync::atomic::AtomicUsize,
    dropped: std::sync::atomic::AtomicU64,
}
impl Inbox {
    fn budget(c: &Config) -> usize {
        INPUT_QUEUE * c.mtu
    }
}
fn bind(c: &Config, tx: mpsc::Sender<Datagram>, inbox: Arc<Inbox>) -> Result<Vec<Port>> {
    use std::sync::atomic::Ordering::Relaxed;
    let budget = Inbox::budget(c);
    let mut out = vec![];
    for &addr in &c.listen {
        let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
            .map_err(err)?;
        let dual = c.dual_stack(addr);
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
        let inbox = inbox.clone();
        let mut bytes = vec![0; MTU_MAX + 1];
        tokio::spawn(async move {
            loop {
                match socket.recv_from(&mut bytes).await {
                    Ok((n, mut src)) => {
                        src.set_ip(src.ip().to_canonical());
                        if inbox.bytes.load(Relaxed) + n > budget {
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
// A UDP connect asks the kernel for its preferred source without transmitting.
// Only ambiguous multi-listener configurations need a route lookup.
fn route_source(target: SocketAddr) -> io::Result<IpAddr> {
    let probe = Socket::new(
        Domain::for_address(target),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    probe.connect(&target.into())?;
    Ok(probe
        .local_addr()?
        .as_socket()
        .ok_or(io::ErrorKind::AddrNotAvailable)?
        .ip())
}
async fn send(ports: &[Port], target: SocketAddr, data: &[u8]) -> io::Result<()> {
    let candidates = ports
        .iter()
        .filter(|p| p.addr.is_ipv4() == target.is_ipv4() || p.dual);
    let source = if candidates.clone().nth(1).is_some() {
        route_source(target).ok()
    } else {
        None
    };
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
        "root_keys":[], "listen":["127.0.0.2:0","127.0.0.1:0"]
    }))
    .unwrap();
    let (tx, _rx) = mpsc::channel(1);
    let ports = bind(&config, tx, Default::default()).unwrap();
    let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    send(&ports, remote.local_addr().unwrap(), b"ping")
        .await
        .unwrap();
    let mut buf = [0; 4];
    let (_, from) = timeout(Duration::from_secs(2), remote.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, ports[1].socket.local_addr().unwrap());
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
    let snapshot = match File::open(c.data.join("snapshot")) {
        Ok(f) => Some(io::BufReader::new(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("snapshot: {e}")),
    };
    let n = Node::start_stream(cfg, &manifest, snapshot, bound(&c.data)?, now()).map_err(err)?;
    persist(&n, c)?;
    Ok(n)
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
        Ok((now(), start.elapsed().as_millis() as u64))
    })
}
async fn saved(writer: Writer) -> Result<(u64, u64)> {
    writer.await.map_err(err)?
}
fn local_status(n: &Node, busy: bool, last: Option<(u64, u64)>, failures: u64) -> Value {
    use rtsk_core::id::hex;
    let mut v = n.status(now());
    v["id"] = hex(&n.db.own).into();
    v["summary"] = hex(&n.digest()).into();
    v["marks"] = Value::Object(
        n.db.marks
            .iter()
            .map(|(id, w)| (hex(id), Value::from(*w)))
            .collect(),
    );
    v["resources"] = json!({"udp_queued":INPUT_QUEUE.saturating_sub(n.input_free),
        "outgoing":n.queue_len(),"assembly_bytes":n.assembly_bytes(),"applied":n.db.applied.len()});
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
    let inbox = Arc::new(Inbox::default());
    let budget = Inbox::budget(&c);
    let ports = bind(&c, tx, inbox.clone())?;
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
            .min(budget.saturating_sub(queued) / c.mtu);
        match event {
            Event::Tick => {
                m.diag(&mut n.diag);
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
                    Err("props") => 0x95,
                    // An immediately expired value never enters the replicated state.
                    Err("expired") => 0,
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
        saved(save(&c, &n)).await.map(|_| ())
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
