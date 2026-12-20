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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_line_names_the_binary_and_version() {
        assert!(version_line().starts_with(concat!("rtsk ", env!("CARGO_PKG_VERSION"))));
    }
}
