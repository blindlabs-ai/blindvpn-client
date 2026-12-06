#![forbid(unsafe_code)]

//! Per-5-tuple strict-FIFO DRR++ sparse-flow boost and CoDel sojourn L3 QoS pacer.
//!
//! Designed for zero hot-path heap allocations after construction, 100% `wasm32`
//! compatibility, strict intra-flow FIFO ordering, and RFC 1624 checksum-safe
//! IPv4/IPv6 ECN CE congestion marking.

pub mod consts;
pub mod pacer;
pub mod types;

#[cfg(test)]
mod tests;

pub use consts::{
    CODEL_INTERVAL_US, CODEL_TARGET_US, DEFAULT_MAX_QUEUED_BYTES, FQ_BUCKETS, QUANTUM_BYTES,
    SPARSE_BACKLOG_LIMIT_BYTES,
};
pub use pacer::L3FlowFairPacer;
pub use types::{
    extract_flow_hash, extract_flow_tuple, extract_session_key, try_mark_ip_ecn_ce, DequeueMeta,
    EnqueueOutcome, FlowTuple, QosPacerStats,
};
