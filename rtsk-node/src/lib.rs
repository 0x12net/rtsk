//! The rtsk node: I/O around the core (UDP socket, timers, snapshot, MQTT
//! over TCP and WebSocket, control socket), config, keys, invites, admin
//! commands, log and the CLI of the `rtsk` binary.

/// The version line printed by `rtsk version` and `rtsk --version`.
pub fn version_line() -> String {
    let base = format!("rtsk {}", env!("CARGO_PKG_VERSION"));
    match option_env!("RTSK_REVISION") {
        Some(rev) => format!("{base} ({rev})"),
        None => base,
    }
}

/// Unix seconds of the build (`RTSK_BUILD_TIME`, the commit time set by
/// `scripts/build.sh`), zero if unknown: the system clock is never below it.
pub fn build_time() -> u64 {
    option_env!("RTSK_BUILD_TIME")
        .and_then(|t| t.parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_line_names_the_binary_and_version() {
        assert!(version_line().starts_with(concat!("rtsk ", env!("CARGO_PKG_VERSION"))));
    }
}
