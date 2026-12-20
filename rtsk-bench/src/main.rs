use rtsk_bench::{Client, payload};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
fn stamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}
// A weak-device run must keep all four large retained records per author.
fn destination(author: &str, i: usize, pilot: bool) -> (String, u64) {
    let (topic, sequence) = if pilot { (4, i + 4) } else { (i, i) };
    (format!("{author}/bench/{topic}"), sequence as u64)
}
fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 3 && args[1] == "denied" {
        return Client::open("deny")?.publish_expect(
            &format!("{}/bench/denied", args[2]),
            b"blocked",
            0x87,
        );
    }
    if !matches!(
        (args.len(), args.get(1).map(String::as_str)),
        (2, Some("sub")) | (6, Some("pub" | "pilot"))
    ) {
        return Err(std::io::Error::other(
            "usage: rtsk-bench sub | denied nID | pub|pilot nID count interval_ms size",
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
        let (key, seq) = destination(&args[2], i, args[1] == "pilot");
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
fn pilot_preserves_the_full_base() {
    for i in 0..3 {
        assert_eq!(
            destination("n1", i, true),
            (String::from("n1/bench/4"), 4 + i as u64)
        );
        assert_ne!(destination("n1", i, false).0, destination("n1", i, true).0);
    }
}
