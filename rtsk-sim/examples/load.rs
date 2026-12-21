//! Per-node UDP payload bytes over a minute at 0.1 changes/s/author.
use rtsk_sim::{Link, Sim};
fn main() {
    let mut s = Sim::new(
        30,
        43,
        Link {
            loss: 0.05,
            ..Default::default()
        },
    );
    s.logging = false;
    s.run(5000);
    s.obs.bytes.fill([0; 11]);
    for round in 0..6 {
        for i in 0..30 {
            s.publish(i, i, "sample", &[round; 128], None).unwrap();
            s.run(if i % 3 == 2 { 334 } else { 333 });
        }
    }
    println!("|Node|REC|FRAG|ACK|SUM|SUMFULL|WANT|DONE|INIT|RESP|CONF|Total|");
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for (i, row) in s.obs.bytes.iter().enumerate() {
        print!("|{i}|");
        for item in &row[1..] {
            print!("{item}|")
        }
        println!("{}|", row.iter().sum::<u64>());
    }
}
