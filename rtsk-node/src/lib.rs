//! The rtsk node: I/O around the core (UDP socket, timers, snapshot, MQTT
//! over TCP and WebSocket, control socket), config, keys, invites, admin
//! commands, log and the CLI of the `rtsk` binary.
//!
//! The code arrives in block 6 of `PLAN.md`; until then the binary only
//! reports its version.

/// The version line printed by `rtsk version` and `rtsk --version`.
pub fn version_line() -> String {
    format!("rtsk {}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_line_names_the_binary_and_version() {
        assert_eq!(
            version_line(),
            format!("rtsk {}", env!("CARGO_PKG_VERSION"))
        );
    }
}
