# rtsk

rtsk (from Ratatoskr, the messenger squirrel of Yggdrasil) is a state
broker for a closed network of servers and IoT devices on top of an overlay
network (yggtail or Tailscale). Every node keeps a full copy of a small
key-value base of signed records; applications talk MQTT 5.0 to their own
node. Members, their names and rights come from a manifest signed by the
administrator's root key; a new node joins with an invite file.

Status: in development; nothing to run yet. The work plan is
[PLAN.md](PLAN.md); agent and contributor rules are in
[CLAUDE.md](CLAUDE.md).

Build: `cargo build --release`; the binary is `target/release/rtsk`.
Linux only.
