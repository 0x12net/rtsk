//! Lifetimes use seconds. Protocol timers use milliseconds.
pub const PROTO: u8 = 1;
pub const VALUE_MAX: usize = 1 << 20;
pub const MAX_RECORD: usize = VALUE_MAX + 65536;
pub const PROPS_MAX: usize = 1024;
pub const MANIFEST_MAX: usize = 65536;
/// Limits of a `_node` status value and its address list: eight IPv6
/// addresses with scope and port, a version and a serial fit.
pub const NODE_MAX: usize = 1024;
/// Bounds of the datagram size taken from a route MTU; every node accepts
/// datagrams up to MTU_MAX.
pub const MTU_MIN: usize = 576;
pub const MTU_MAX: usize = 65000;
pub const NODE_ADDRS: usize = 8;
/// Down peers listed in the local status reply.
pub const NODE_DOWN: usize = 64;
pub const QUOTA_TOPICS: usize = 256;
pub const QUOTA_BYTES: usize = 4 << 20;
pub const RESERVE_TOPICS: usize = 16;
pub const APP_TTL: u64 = 3 * 86400;
pub const TTL_MAX: u64 = 30 * 86400;
pub const CLOCK_SKEW: u64 = 60;
pub const RTO_MIN: u64 = 200;
pub const RTO_INIT: u64 = 500;
pub const RTO_MAX: u64 = 3000;
pub const RETRIES: u8 = 6;
pub const ACK_DELAY: u64 = 20;
pub const ACK_EVERY: usize = 8;
pub const CWND_INIT: usize = 4;
pub const CWND_MIN: usize = 2;
pub const CWND_MAX: usize = 256;
pub const INPUT_QUEUE: usize = 1024;
/// Bytes of received datagrams the host queues for the core.
pub const INPUT_BYTES: usize = 2 << 20;
pub const REASSEMBLY_MAX: usize = 32 << 20;
pub const REASSEMBLY_PER_PEER: usize = 4;
pub const REASSEMBLY_TIMEOUT: u64 = 30000;
pub const SUM_PERIOD: u64 = 30000;
pub const WANT_PARALLEL: usize = 4;
pub const WANT_TIMEOUT: u64 = 10000;
pub const ADDR_RETRY: u64 = 60000;
pub const ADDR_CHECK: u64 = 30000;
/// Counters below the highest one a session's datagrams may arrive late by.
pub const REPLAY_WINDOW: u64 = 2048;
pub const SEQ_BLOCK: u64 = 1024;
/// How far above the highest own sequence seen a node without its seq file
/// continues.
pub const SEQ_GAP: u64 = 1 << 32;
pub const START_WAIT: u64 = 5000;
pub const GC_PERIOD: u64 = 10000;
pub const INVITE_SCRYPT: (u8, u32, u32) = (16, 8, 1);
