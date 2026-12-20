use rtsk_bench::{Client, payload};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
fn stamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}
fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 6 && args.get(1).map(String::as_str) != Some("sub") {
        return Err(std::io::Error::other(
            "usage: rtsk-bench sub | pub nID count interval_ms size",
        ));
    }
    if args[1] == "sub" {
        let mut client = Client::open("watch")?;
        client.subscribe()?;
        loop {
            let msg = client.next_value()?;
            if let Some(tag) = payload::parse(&msg) {
                println!("{} n{}/bench/{} {}", stamp(), tag.node, tag.seq, tag.t);
            }
        }
    }
    let mut client = Client::open("load")?;
    let count = args[3].parse::<usize>().unwrap();
    for i in 0..count {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(args[4].parse().unwrap()))
        }
        let key = format!("{}/bench/{i}", args[2]);
        let tag = payload::Stamp {
            t: stamp(),
            node: args[2].trim_start_matches('n').parse().unwrap(),
            seq: i as u64,
        };
        let value = payload::encode(tag, args[5].parse().unwrap());
        client.publish(&key, &value)?;
    }
    Ok(())
}
