//! The `rtsk` binary.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["version"] | ["--version"] => {
            println!("{}", rtsk_node::version_line());
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: rtsk version");
            ExitCode::from(2)
        }
    }
}
