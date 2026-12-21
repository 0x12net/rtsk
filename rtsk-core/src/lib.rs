//! Node core without I/O: records, base, manifest, protocol, delivery,
//! anti-entropy and requests to another node (P4), signed as own records.
//!
//! No sockets, clocks, timers, disk or own randomness: everything comes in
//! as events carrying the current time, everything goes out as commands.
//! This keeps the core deterministic, so the simulator (`rtsk-sim`) runs
//! the same code as the product.
//!
//! Modules:
//! - `consts`: protocol limits and timers.
//! - `id`: member IDs and hex.
//! - `record`: signed records, their checks and drop reasons.
//! - `manifest`: the root-signed member list and its `accept_to` rules.
//! - `db`: the base: current values, per-author indices and watermarks.
//! - `snapshot`: the portable state saved by the host.
//! - `wire`: datagram formats.
//! - `pair`: static pair keys between members.
//! - `session`: handshakes, sessions and the replay window.
//! - `peer`: delivery to one member within one session.
//! - `frag`: fragment assembly.
//! - `node`: the event-driven node: own writes, received records, status
//!   and timers; its submodules hold the rest of its state:
//!   - `node::transport`: sessions, routes, route sizes and peer delivery;
//!   - `node::repair`: SUM, SUMFULL, WANT and DONE, and the startup
//!     window, replaceable as a whole;
//!   - `node::membership`: installing a manifest and what follows from it.
pub mod consts;
pub mod db;
pub mod frag;
pub mod id;
pub mod manifest;
pub mod node;
pub mod pair;
pub mod peer;
pub mod record;
pub mod session;
pub mod snapshot;
pub mod wire;
