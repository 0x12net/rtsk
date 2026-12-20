//! The `rtsk` binary as a process.

use std::process::Command;

fn rtsk(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rtsk"))
        .args(args)
        .output()
        .expect("run rtsk")
}

#[test]
fn version_prints_the_version() {
    for arg in ["version", "--version"] {
        let out = rtsk(&[arg]);
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            rtsk_node::version_line()
        );
    }
}

#[test]
fn unknown_command_exits_with_usage() {
    let out = rtsk(&["nope"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage: rtsk"));
}
