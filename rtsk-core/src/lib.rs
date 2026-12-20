//! Node core without I/O: records, base, manifest, protocol, delivery,
//! anti-entropy and writes to another node's topic (P4).
//!
//! No sockets, clocks, timers, disk or own randomness: everything comes in
//! as events carrying the current time, everything goes out as commands.
//! This keeps the core deterministic, so the simulator (`rtsk-sim`) runs
//! the same code as the product.
//!
pub mod consts;
pub mod db;
pub mod frag;
pub mod id;
pub mod manifest;
pub mod node;
pub mod pair;
pub mod peer;
pub mod record;
pub mod snapshot;
pub mod wire;
