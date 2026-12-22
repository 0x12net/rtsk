//! Node core without I/O: records, base, manifest, protocol, delivery,
//! sync by a path hash tree and requests to another node (P4), signed as own records.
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
//! - `db`: the base: current values, per-author indices, the hash tree
//!   and the own shadows.
//! - `tree`: the path hash tree that sync compares.
//! - `snapshot`: the portable state saved by the host.
//! - `sub`: `_sub` values, their filters and matching.
//! - `wire`: datagram formats.
//! - `pair`: static pair keys between members.
//! - `session`: handshakes, sessions and the replay window.
//! - `peer`: delivery to one member within one session.
//! - `frag`: fragment assembly.
//! - `node`: the event-driven node: own writes, received records, status
//!   and timers; its submodules hold the rest of its state:
//!   - `node::transport`: sessions, routes, route sizes and peer delivery;
//!   - `node::sync`: the sync exchange in both roles, partner choice and
//!     timing, the refusal memory and the wait of a lost seq file;
//!   - `node::membership`: installing a manifest and what follows from it;
//!   - `node::subs`: writing the own `_sub` and the members' filters;
//!   - `node::push`: whom an own record goes to, and the down and
//!     interest catch-ups;
//!   - `node::adversary` (feature `adversary`, simulator only): taps on
//!     the messages of a core that the simulator turns malicious.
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
pub mod sub;
pub mod tree;
pub mod wire;
