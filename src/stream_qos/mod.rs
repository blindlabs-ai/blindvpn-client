#![forbid(unsafe_code)]

//! BlindTurbo Engine 3: Universal L4 Flow-Physics QoS (`FlowCadenceTracker` + `FqCodelScheduler`),
//! Negative-Only Tracker Sinkhole & LL-HLS ABR-Lock Telemetry.
//!
//! Zero-dependency, `#![forbid(unsafe_code)]`, `wasm32`-compatible core:
//! - Domain-agnostic L4 `FlowCadenceTracker`: fixed-size zero-alloc table keyed ONLY by opaque
//!   `flow_hash: u64`, classifying flows from packet size, inter-arrival pauses (`>= 120 ms`),
//!   downstream byte asymmetry (`rx > 4 * tx`), and continuous saturation into
//!   `SparseInteractive` (Lane 0), `PeriodicMedia` (Lane 1), or `SustainedBulk` (Lane 2).
//! - Per-flow Deficit Round-Robin + RFC 8290 CoDel (`CODEL_TARGET_MS = 5`,
//!   `CODEL_INTERVAL_MS = 100`) scheduler (`FqCodelScheduler`) isolating interactive and periodic
//!   media flows strictly ahead of competing bulk elephants without hostname tables.
//! - Negative-only host sinkholing (`classify_stream_host`): `allow_sinkhole: true` ONLY for
//!   verified ad/telemetry trackers; all unseen sites and raw IPs default to `allow_sinkhole: false`.
//! - Live `120`-segment (`250 ms` LL-HLS) counterfactual simulator (`Raw FIFO uncoded` vs
//!   `BlindVPN Universal L4 FQ-CoDel + Adaptive GF(256) FEC`) wired directly to `crate::fec_turbo`.

pub mod consts;
pub mod shaper;
pub mod types;

#[cfg(test)]
mod tests;

pub use consts::{
    CODEL_INTERVAL_MS, CODEL_TARGET_MS, FLOW_PAUSE_THRESHOLD_MS, FLOW_TABLE_CAP, FQ_BUCKETS,
    FQ_BUCKET_CAP, INTERACTIVE_TARGET_BUFFER_MS, LANE_QUEUE_CAP, LLHLS_PARTIAL_SEGMENTS,
    LLHLS_SEGMENT_DURATION_MS, STREAM_TARGET_BUFFER_MS,
};
pub use shaper::{
    classify_stream_host, is_streaming_tracker_host, run_stream_qos_telemetry, FqCodelScheduler,
};
pub use types::{
    FlowBehavior, FlowCadenceEntry, FlowCadenceTracker, QueuedPacket, StreamAbrScheduler,
    StreamPlatform, StreamPolicy, StreamQosReport,
};
