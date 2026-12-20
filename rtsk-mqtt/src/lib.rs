//! MQTT 5.0 broker without I/O: codec, topics, ACL, sessions and the
//! subscription index.
//!
//! Like the core, it takes bytes and the current time and returns bytes
//! and actions; the node does the socket work.
//!
//! The code arrives in block 5 of `PLAN.md`.
