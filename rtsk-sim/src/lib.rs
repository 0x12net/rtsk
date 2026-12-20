//! Deterministic network simulator: many cores, a virtual clock and a
//! network model with loss, delay, partitions and CPU limits. Two runs
//! with one seed give the same events. Heavy scenarios are `#[ignore]`
//! tests, run by `scripts/check.sh --heavy`.
//!
//! The code arrives in block 4 of `PLAN.md`.
