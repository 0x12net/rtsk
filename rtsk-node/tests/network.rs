//! Real controlling terminals and independent localhost node processes.
#[test]
fn admin_join_publish_revoke() {
    let status = std::process::Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/network.py"))
        .arg(env!("CARGO_BIN_EXE_rtsk"))
        .status()
        .unwrap();
    assert!(status.success());
}
