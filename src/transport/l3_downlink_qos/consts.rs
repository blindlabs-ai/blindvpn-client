//! Capacity and CoDel timing constants for `l3_downlink_qos`.

pub const FQ_BUCKETS: usize = 256;
pub const QUANTUM_BYTES: usize = 1_500;
pub const SPARSE_BACKLOG_LIMIT_BYTES: u32 = 3_000;
pub const CODEL_TARGET_US: u64 = 5_000;
pub const CODEL_INTERVAL_US: u64 = 100_000;
pub const DEFAULT_MAX_QUEUED_BYTES: usize = 262_144;

pub(super) const FLOW_BUCKETS: usize = 1_024;
pub(super) const SESSION_BUCKETS: usize = 1_024;
pub(super) const PROBE_LIMIT: usize = 32;
pub(super) const PREALLOC_SLOTS: usize = 512;
pub(super) const MAX_SLOTS: usize = 2_048;
pub(super) const SLOT_INIT_CAP: usize = 1_600;
pub(super) const NONE_IDX: u32 = u32::MAX;
pub(super) const NONE_FLOW: u16 = u16::MAX;
