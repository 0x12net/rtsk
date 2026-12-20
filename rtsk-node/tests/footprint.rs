//! Diagnostic only. Measures the real process outside the constrained overlay group.
use ed25519_dalek::SigningKey;
use rtsk_core::{
    consts::{APP_TTL, QUOTA_BYTES},
    db::Db,
    id::hex,
    manifest::{Manifest, Member},
    pair,
    record::{Record, Write},
    wire::Msg,
};
use std::{
    fs,
    net::UdpSocket,
    os::unix::fs::PermissionsExt,
    process::{Child, Command},
    thread::sleep,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const BIN: &str = env!("CARGO_BIN_EXE_rtsk");
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn cpu(pid: u32) -> u64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    stat.split_whitespace()
        .skip(13)
        .take(2)
        .map(|s| s.parse::<u64>().unwrap())
        .sum()
}
fn key() -> SigningKey {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}
fn public(k: &SigningKey) -> String {
    hex(k.verifying_key().as_bytes())
}

#[test]
#[ignore = "allocates a 120 MiB database and runs a real server for ten seconds"]
fn full_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let root = key();
    let keys: Vec<_> = (0..30).map(|_| key()).collect();
    let mut sockets: Vec<_> = (0..30)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let nodes = keys
        .iter()
        .enumerate()
        .map(|(i, k)| Member {
            key: public(k),
            name: format!("n{i}"),
            tags: vec![],
            addr: vec![sockets[i].local_addr().unwrap()],
            accept_to: vec![],
        })
        .collect();
    let m = Manifest {
        v: 1,
        network: "probe".into(),
        serial: 1,
        root_keys: vec![public(&root)],
        nodes,
    };
    let signed = m.sign(&root).unwrap();
    let own = m.nodes[0].id();
    let mut db = Db::new(own, &signed, &m.root_keys).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sign = |k: &SigningKey, n: u64, path: &str, value: &[u8]| {
        Record::sign(
            k,
            n,
            n - 1,
            Write {
                path,
                value,
                expires: now + APP_TTL,
                flags: 2,
                props: &[],
            },
        )
        .unwrap()
    };
    for k in &keys {
        let first = sign(k, 1, "sample", &[0; 128]);
        let mut remaining = QUOTA_BYTES - first.raw.len();
        db.accept(first, now).unwrap();
        for n in 2..=5 {
            let topic = format!("bulk/{n}");
            let overhead = sign(k, n, &topic, &[]).raw.len();
            let size = remaining.min(QUOTA_BYTES / 4) - overhead;
            let r = sign(k, n, &topic, &vec![n as u8; size]);
            remaining -= r.raw.len();
            db.accept(r, now).unwrap();
        }
        assert_eq!(remaining, 0);
    }
    fs::create_dir(path.join("data")).unwrap();
    fs::write(path.join("data/snapshot"), db.snapshot()).unwrap();
    drop(db);
    fs::write(path.join("data/manifest"), signed).unwrap();
    let seed = path.join("node.key");
    fs::write(&seed, format!("{}\n", hex(&keys[0].to_bytes()))).unwrap();
    fs::set_permissions(seed, fs::Permissions::from_mode(0o600)).unwrap();
    let dst = sockets.remove(0).local_addr().unwrap();
    let cfg = serde_json::json!({"listen":[dst],"root_keys":m.root_keys,"snapshot_period":"4s","mqtt":{"listen":[]}});
    fs::write(path.join("rtsk.yaml"), cfg.to_string()).unwrap();
    let start = Instant::now();
    let mut child = Process(
        Command::new(BIN)
            .current_dir(path)
            .arg("run")
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id();
    while !path.join("data/control.sock").exists() {
        assert!(child.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(25));
        sleep(Duration::from_millis(2))
    }
    let status = || {
        let out = Command::new(BIN)
            .current_dir(path)
            .arg("status")
            .output()
            .unwrap();
        assert!(out.status.success());
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let before = status();
    assert_eq!(before["records"], 151);
    let cold = start.elapsed();
    let hz = String::from_utf8(
        Command::new("getconf")
            .arg("CLK_TCK")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .parse::<f64>()
    .unwrap();
    let t = Instant::now();
    let initial = cpu(pid);
    for (i, socket) in sockets.iter().enumerate() {
        let r = sign(&keys[i + 1], 6, "sample", &[1; 128]);
        let s = pair::shared(&keys[i + 1], &keys[0].verifying_key()).unwrap();
        let k = pair::key(&s, r.author, own);
        let msg = Msg::Rec(1, 0, vec![r.raw.to_vec()]).encode(r.author, 1, 1, &k);
        socket.send_to(&msg, dst).unwrap();
        sleep(Duration::from_secs_f64(10. / 29.));
    }
    let usage = 100. * (cpu(pid) - initial) as f64 / hz / t.elapsed().as_secs_f64();
    // Each simulated author must have received the acknowledgement for its update.
    for (i, socket) in sockets.iter().enumerate() {
        let author = rtsk_core::id::id(keys[i + 1].verifying_key().as_bytes());
        let s = pair::shared(&keys[i + 1], &keys[0].verifying_key()).unwrap();
        let k = pair::key(&s, own, author);
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 1200];
        loop {
            let (n, src) = socket.recv_from(&mut buf).unwrap();
            assert_eq!(src, dst);
            let ((sender, ..), msg) = Msg::parse(&buf[..n], 1200, |_| Some(k)).unwrap();
            assert_eq!(sender, own);
            if let Msg::Ack(ranges, _) = msg {
                assert!(ranges.contains(&(1, 1)));
                break;
            }
        }
    }
    let after = status();
    assert_eq!(after["records"], 151);
    assert_eq!(after["snapshot"]["failures"], 0);
    assert!(after["snapshot"]["last_success_ms"].is_number());
    assert!(after["resources"]["rss_kib"].as_u64().unwrap() > 0);
    assert_eq!(after["marks"].as_object().unwrap().len(), 31);
    println!(
        "snapshot {} resources {}",
        after["snapshot"], after["resources"]
    );
    println!(
        "cold start to status {cold:?}, 29 remote updates over {:?}, CPU {usage:.2}% of one core",
        t.elapsed()
    );
    for line in fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .filter(|s| s.starts_with("VmRSS:") || s.starts_with("VmHWM:"))
    {
        println!("{line}")
    }
}
