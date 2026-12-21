use rtsk_bench::{Client, payload};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
fn stamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}
// Each publication gets its own topic, so every sample stays retained.
fn destination(author: &str, i: usize) -> (String, u64) {
    (format!("{author}/bench/{i}"), i as u64)
}
fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if !matches!(
        (args.len(), args.get(1).map(String::as_str)),
        (2, Some("sub")) | (6, Some("pub"))
    ) {
        return Err(std::io::Error::other(
            "usage: rtsk-bench sub | pub nID count interval_ms size",
        ));
    }
    if args[1] == "sub" {
        let mut client = Client::open("watch")?;
        client.subscribe()?;
        loop {
            let (topic, msg) = client.next_value()?;
            let received = stamp();
            let tag = payload::parse(&msg)
                .ok_or_else(|| std::io::Error::other("invalid benchmark payload"))?;
            println!(
                "{} n{}/bench/{} {} {} {}",
                received,
                tag.node,
                tag.seq,
                tag.t,
                topic,
                msg.len()
            );
        }
    }
    let mut client = Client::open("load")?;
    let count = args[3].parse::<usize>().unwrap();
    for i in 0..count {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(args[4].parse().unwrap()))
        }
        let (key, seq) = destination(&args[2], i);
        let tag = payload::Stamp {
            t: stamp(),
            node: args[2].trim_start_matches('n').parse().unwrap(),
            seq,
        };
        let value = payload::encode(tag, args[5].parse().unwrap());
        client.publish(&key, &value)?;
    }
    Ok(())
}

#[test]
fn each_publication_has_its_own_topic() {
    assert_eq!(destination("n1", 2), (String::from("n1/bench/2"), 2));
    assert_ne!(destination("n1", 0).0, destination("n1", 1).0);
}
