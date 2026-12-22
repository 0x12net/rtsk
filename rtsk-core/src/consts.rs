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
/// Limits of a `_sub` value: bytes and filters.
pub const SUB_MAX: usize = 4096;
pub const SUB_FILTERS: usize = 128;
/// A changed union is written once it has not changed for SUB_DEBOUNCE, at
/// the latest SUB_START after its first unwritten change, and never before
/// SUB_START after the start.
pub const SUB_DEBOUNCE: u64 = 1000;
pub const SUB_START: u64 = 10000;
/// Down peers listed in the local status reply.
pub const NODE_DOWN: usize = 64;
pub const QUOTA_TOPICS: usize = 256;
pub const QUOTA_TOMBSTONES: usize = 1024;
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
/// Records within TREE_MARGIN seconds of expiry are outside the hash
/// tree; expired ones stay in the base for TREE_MARGIN + CLOCK_SKEW more.
pub const TREE_MARGIN: u64 = 2 * CLOCK_SKEW;
/// Every SYNC_RANDOM-th sync time the partner is a random member.
pub const SYNC_RANDOM: u64 = 4;
/// Unanswered queries of a sync, and queries per sync.
pub const SYNC_PARALLEL: usize = 8;
pub const SYNC_QUERIES: usize = 4096;
/// SYNC frames to one member not acknowledged yet at which it is asked
/// nothing more; it is answered nothing more once they and its WANTs that
/// still wait for DONE are as many.
pub const SYNC_UNACKED: usize = 64;
/// Milliseconds a sync query waits for its answer.
pub const SYNC_TIMEOUT: u64 = 15000;
/// Milliseconds a node's first sync may run before it ends incomplete
/// (the sync period when longer): a new member's base moves in one sync.
pub const SYNC_LONG: u64 = 600_000;
/// Records under a vertex that a FLAT reply lists at most.
pub const FLAT_MAX: usize = 16;
/// Records in the refusal memory.
pub const REFUSED_MAX: usize = 4096;
pub const ADDR_RETRY: u64 = 60000;
pub const ADDR_CHECK: u64 = 30000;
/// Counters below the highest one a session's datagrams may arrive late by.
pub const REPLAY_WINDOW: u64 = 2048;
pub const SEQ_BLOCK: u64 = 1024;
/// How far above the highest own sequence seen a node without its seq file
/// continues.
pub const SEQ_GAP: u64 = 1 << 32;
pub const GC_PERIOD: u64 = 10000;
pub const INVITE_SCRYPT: (u8, u32, u32) = (16, 8, 1);
