//! Per-node UDP payload bytes over a minute at 0.1 changes/s/author, first
//! with every node subscribed to `#`, then with one subscriber per topic.
use rtsk_core::id::hex;
use rtsk_sim::{Link, Sim};
const N: usize = 30;
/// Datagram types in the table: REC, FRAG, ACK, SYNC, INIT, RESP, CONF.
const TYPES: [usize; 7] = [1, 2, 3, 4, 8, 9, 10];
fn measure(one_subscriber: bool) -> Vec<[u64; 11]> {
    let mut s = Sim::new(
        N,
        43,
        Link {
            loss: 0.05,
            ..Default::default()
        },
    );
    s.logging = false;
    if one_subscriber {
        // Node i + 1 alone subscribes to the topic of node i.
        for i in 0..N {
            let filter = format!("{}/sample", hex(&s.id(i)));
            s.subscribe((i + 1) % N, &[&filter]);
        }
    }
    // Measure once every `_sub` has spread.
    s.run(rtsk_core::consts::SUB_START + 2000);
    s.obs.bytes.fill([0; 11]);
    for round in 0..6 {
        for i in 0..N {
            s.publish(i, i, "sample", &[round; 128], None).unwrap();
            s.run(if i % 3 == 2 { 334 } else { 333 });
        }
    }
    s.obs.bytes
}
fn table(title: &str, rows: &[[u64; 11]]) {
    println!("{title}\n");
    println!("|Node|REC|FRAG|ACK|SYNC|INIT|RESP|CONF|Total|");
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
    let mut sum = [0u64; 11];
    for (i, row) in rows.iter().enumerate() {
        print!("|{i}|");
        for t in TYPES {
            print!("{}|", row[t]);
            sum[t] += row[t];
        }
        println!("{}|", row.iter().sum::<u64>());
    }
    print!("|All|");
    for t in TYPES {
        print!("{}|", sum[t]);
    }
    println!("{}|\n", sum.iter().sum::<u64>());
}
fn main() {
    table("Every node subscribes to `#`:", &measure(false));
    table("One subscriber per topic:", &measure(true));
}
