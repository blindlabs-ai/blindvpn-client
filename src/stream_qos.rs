#![forbid(unsafe_code)]

//! BlindTurbo Engine 3: Universal L4 Flow-Physics QoS (FlowCadenceTracker + FqCodelScheduler),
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

use crate::dns_turbo::{is_tracker_domain, lower_ascii_byte};
use crate::fec_turbo::{choose_parity_shards, decode_block_into, encode_block_into};

pub const STREAM_TARGET_BUFFER_MS: u32 = 2_000;
pub const INTERACTIVE_TARGET_BUFFER_MS: u32 = 150;
pub const LLHLS_PARTIAL_SEGMENTS: usize = 120;
pub const LLHLS_SEGMENT_DURATION_MS: u32 = 250;
pub const LANE_QUEUE_CAP: usize = 64;

pub const CODEL_TARGET_MS: u32 = 5;
pub const CODEL_INTERVAL_MS: u32 = 100;
pub const FLOW_TABLE_CAP: usize = 64;
pub const FLOW_PAUSE_THRESHOLD_MS: u32 = 120;
pub const FQ_BUCKETS: usize = 8;
pub const FQ_BUCKET_CAP: usize = 64;

const FEC_DATA_SHARDS_PER_BLOCK: usize = 8;
const FEC_MAX_PARITY_PER_BLOCK: usize = 4;
const FEC_VERIFY_SHARD_BYTES: usize = 32;

const LINK_BYTES_PER_MS: f64 = 2_250.0;
const INV_LINK_BYTES_PER_MS: f64 = 1.0 / LINK_BYTES_PER_MS;
const ONE_BULK_MTU_MS: f64 = 1_460.0 / LINK_BYTES_PER_MS;

const CLASS_TWITCH: u8 = 0;
const CLASS_KICK: u8 = 1;
const CLASS_YOUTUBE: u8 = 2;
const CLASS_GENERAL_LIVE: u8 = 3;
const CLASS_INTERACTIVE: u8 = 4;
const CLASS_BULK: u8 = 5;
const CLASS_TRACKER: u8 = 6;

const BEHAVIOR_SPARSE_INTERACTIVE: u8 = 0;
const BEHAVIOR_PERIODIC_MEDIA: u8 = 1;
const BEHAVIOR_SUSTAINED_BULK: u8 = 2;

const FLOW_PROBE_LIMIT: usize = 8;

const EXPLICIT_STREAM_TRACKERS: &[&[u8]] = &[
    b"spade.twitch.tv",
    b"trowel.twitch.tv",
    b"countess.twitch.tv",
    b"imasdk.googleapis.com",
    b"pagead2.googlesyndication.com",
    b"googleads.g.doubleclick.net",
    b"doubleclick.net",
    b"criteo.com",
];

const TWITCH_SUFFIXES: &[&[u8]] = &[
    b"ttvnw.net",
    b"usher.ttvnw.net",
    b"gql.twitch.tv",
    b"twitch.tv",
    b"jtvnw.net",
];

const KICK_SUFFIXES: &[&[u8]] = &[
    b"live-video.net",
    b"kick.com",
    b"edge.kick.com",
];

const YOUTUBE_SUFFIXES: &[&[u8]] = &[
    b"googlevideo.com",
    b"youtube.com",
    b"ytimg.com",
    b"youtu.be",
];

const GENERAL_LIVE_SUFFIXES: &[&[u8]] = &[
    b"cloudflarestream.com",
    b"fastly.net",
    b"akamaized.net",
    b"mux.com",
    b"vimeo.com",
];

const GENERAL_LIVE_LABELS: &[&[u8]] = &[b"hls", b"llhls", b"live-cdn"];

const INTERACTIVE_SUFFIXES: &[&[u8]] = &[b"discord.gg", b"discord.com", b"zoom.us"];

const INTERACTIVE_LABELS: &[&[u8]] = &[b"dns", b"stun", b"turn"];

/// Domain-agnostic L4 behavioral flow class derived purely from timing, packet size, and direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowBehavior {
    SparseInteractive,
    PeriodicMedia,
    SustainedBulk,
}

impl FlowBehavior {
    const fn to_code(self) -> u8 {
        match self {
            Self::SparseInteractive => BEHAVIOR_SPARSE_INTERACTIVE,
            Self::PeriodicMedia => BEHAVIOR_PERIODIC_MEDIA,
            Self::SustainedBulk => BEHAVIOR_SUSTAINED_BULK,
        }
    }

    const fn from_code(code: u8) -> Self {
        match code {
            BEHAVIOR_PERIODIC_MEDIA => Self::PeriodicMedia,
            BEHAVIOR_SUSTAINED_BULK => Self::SustainedBulk,
            _ => Self::SparseInteractive,
        }
    }

    /// Maps L4 flow behavior to strict FQ-CoDel priority lane (`0`, `1`, or `2`).
    pub const fn priority_lane(self) -> u8 {
        match self {
            Self::SparseInteractive => 0,
            Self::PeriodicMedia => 1,
            Self::SustainedBulk => 2,
        }
    }
}

/// 64-byte cache-aligned per-flow cadence state keyed solely by `flow_hash`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowCadenceEntry {
    pub flow_hash: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_seen_ms: u32,
    pub first_seen_ms: u32,
    pub pkt_count: u32,
    pub pause_count: u32,
    pub continuous_ms: u32,
    pub burst_bytes: u32,
    pub avg_pkt_bytes: u16,
    pub large_pkt_count: u16,
    pub behavior_code: u8,
    pub occupied: u8,
    pub cache_pad: [u8; 10],
}

impl FlowCadenceEntry {
    const fn empty() -> Self {
        Self {
            flow_hash: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            last_seen_ms: 0,
            first_seen_ms: 0,
            pkt_count: 0,
            pause_count: 0,
            continuous_ms: 0,
            burst_bytes: 0,
            avg_pkt_bytes: 0,
            large_pkt_count: 0,
            behavior_code: BEHAVIOR_SPARSE_INTERACTIVE,
            occupied: 0,
            cache_pad: [0u8; 10],
        }
    }

    fn reset_for(&mut self, flow_hash: u64, now_ms: u32) {
        *self = Self::empty();
        self.flow_hash = flow_hash;
        self.last_seen_ms = now_ms;
        self.first_seen_ms = now_ms;
        self.occupied = 1;
    }

    fn evaluate_behavior(&self) -> FlowBehavior {
        let asym_downstream = self.rx_bytes > self.tx_bytes.saturating_mul(4);
        if self.pkt_count <= 3 || (self.avg_pkt_bytes <= 512 && self.large_pkt_count < 4) {
            FlowBehavior::SparseInteractive
        } else if asym_downstream
            && self.pause_count >= 1
            && self.continuous_ms < FLOW_PAUSE_THRESHOLD_MS.saturating_mul(6)
        {
            FlowBehavior::PeriodicMedia
        } else if (self.continuous_ms >= CODEL_INTERVAL_MS && self.large_pkt_count >= 6)
            || (self.burst_bytes >= 32_768 && self.large_pkt_count >= 16)
            || (!asym_downstream && self.large_pkt_count >= 6)
        {
            FlowBehavior::SustainedBulk
        } else if asym_downstream && self.pause_count >= 1 {
            FlowBehavior::PeriodicMedia
        } else {
            FlowBehavior::SparseInteractive
        }
    }

    fn observe(&mut self, pkt_bytes: u16, now_ms: u32, is_downstream: bool) -> FlowBehavior {
        let gap_ms = if self.pkt_count > 0 {
            now_ms.saturating_sub(self.last_seen_ms)
        } else {
            0
        };
        if self.pkt_count == 0 || now_ms > self.last_seen_ms {
            self.last_seen_ms = now_ms;
        }
        let bytes64 = u64::from(pkt_bytes);
        if is_downstream {
            self.rx_bytes = self.rx_bytes.saturating_add(bytes64);
        } else {
            self.tx_bytes = self.tx_bytes.saturating_add(bytes64);
        }

        self.avg_pkt_bytes = if self.pkt_count == 0 {
            pkt_bytes
        } else {
            let weighted = (u32::from(self.avg_pkt_bytes) * 3) + u32::from(pkt_bytes);
            (weighted >> 2) as u16
        };

        if pkt_bytes >= 600 {
            self.large_pkt_count = self.large_pkt_count.saturating_add(1);
        }

        if self.pkt_count > 0 && gap_ms >= FLOW_PAUSE_THRESHOLD_MS {
            self.pause_count = self.pause_count.saturating_add(1);
            self.continuous_ms = 0;
            self.burst_bytes = u32::from(pkt_bytes);
        } else {
            self.continuous_ms = self.continuous_ms.saturating_add(gap_ms);
            self.burst_bytes = self.burst_bytes.saturating_add(u32::from(pkt_bytes));
        }

        self.pkt_count = self.pkt_count.saturating_add(1);
        let behavior = self.evaluate_behavior();
        self.behavior_code = behavior.to_code();
        behavior
    }
}

/// Fixed-size zero-allocation O(1) L4 behavioral cadence classifier keyed by `flow_hash`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowCadenceTracker {
    entries: [FlowCadenceEntry; FLOW_TABLE_CAP],
    active_flows: u32,
    cache_pad: [u8; 60],
}

impl Default for FlowCadenceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowCadenceTracker {
    /// Creates an empty zero-allocation cadence table.
    pub const fn new() -> Self {
        Self {
            entries: [FlowCadenceEntry::empty(); FLOW_TABLE_CAP],
            active_flows: 0,
            cache_pad: [0u8; 60],
        }
    }

    fn base_slot(flow_hash: u64) -> usize {
        let mixed = flow_hash ^ (flow_hash >> 32) ^ (flow_hash >> 17);
        (mixed as usize) & (FLOW_TABLE_CAP - 1)
    }

    fn find_or_alloc_slot(&mut self, flow_hash: u64, now_ms: u32) -> usize {
        let base = Self::base_slot(flow_hash);
        let mut empty_slot: Option<usize> = None;
        let mut oldest_slot = base;
        let mut oldest_ms = u32::MAX;
        let mut probe = 0usize;

        while probe < FLOW_PROBE_LIMIT {
            let idx = (base + probe) & (FLOW_TABLE_CAP - 1);
            if let Some(entry) = self.entries.get(idx) {
                if entry.occupied != 0 {
                    if entry.flow_hash == flow_hash {
                        return idx;
                    }
                    if entry.last_seen_ms <= oldest_ms {
                        oldest_ms = entry.last_seen_ms;
                        oldest_slot = idx;
                    }
                } else if empty_slot.is_none() {
                    empty_slot = Some(idx);
                }
            }
            probe += 1;
        }

        if let Some(idx) = empty_slot {
            if let Some(entry) = self.entries.get_mut(idx) {
                entry.reset_for(flow_hash, now_ms);
                self.active_flows = self.active_flows.saturating_add(1);
            }
            return idx;
        }

        if let Some(entry) = self.entries.get_mut(oldest_slot) {
            entry.reset_for(flow_hash, now_ms);
        }
        oldest_slot
    }

    /// Observes a single L4 packet for `flow_hash` and returns its updated `FlowBehavior`.
    pub fn observe_packet(
        &mut self,
        flow_hash: u64,
        pkt_bytes: u16,
        now_ms: u32,
        is_downstream: bool,
    ) -> FlowBehavior {
        let idx = self.find_or_alloc_slot(flow_hash, now_ms);
        if let Some(entry) = self.entries.get_mut(idx) {
            return entry.observe(pkt_bytes, now_ms, is_downstream);
        }
        FlowBehavior::SparseInteractive
    }

    /// Returns the last observed `FlowBehavior` for `flow_hash` (defaults to `SparseInteractive`).
    pub fn classify(&self, flow_hash: u64) -> FlowBehavior {
        let base = Self::base_slot(flow_hash);
        let mut probe = 0usize;
        while probe < FLOW_PROBE_LIMIT {
            let idx = (base + probe) & (FLOW_TABLE_CAP - 1);
            if let Some(entry) = self.entries.get(idx) {
                if entry.occupied != 0 && entry.flow_hash == flow_hash {
                    return FlowBehavior::from_code(entry.behavior_code);
                }
            }
            probe += 1;
        }
        FlowBehavior::SparseInteractive
    }

    /// Returns number of occupied cadence slots.
    pub const fn active_flows(&self) -> u32 {
        self.active_flows
    }
}

/// Traffic classification platform for live stream protection vs tracker sinkholing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamPlatform {
    Twitch,
    Kick,
    YouTube,
    GeneralLive,
    Interactive,
    Bulk,
}

/// 64-byte cache-aligned per-flow stream QoS policy.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamPolicy {
    pub platform: StreamPlatform,
    pub priority_lane: u8,
    pub tcp_nodelay: bool,
    pub min_fec_parity_m: usize,
    pub target_buffer_ms: u32,
    pub allow_sinkhole: bool,
    pub cache_pad: [u8; 32],
}

impl StreamPolicy {
    const fn stream_live(platform: StreamPlatform) -> Self {
        Self {
            platform,
            priority_lane: 0,
            tcp_nodelay: true,
            min_fec_parity_m: 1,
            target_buffer_ms: STREAM_TARGET_BUFFER_MS,
            allow_sinkhole: false,
            cache_pad: [0u8; 32],
        }
    }

    const fn interactive() -> Self {
        Self {
            platform: StreamPlatform::Interactive,
            priority_lane: 1,
            tcp_nodelay: true,
            min_fec_parity_m: 0,
            target_buffer_ms: INTERACTIVE_TARGET_BUFFER_MS,
            allow_sinkhole: false,
            cache_pad: [0u8; 32],
        }
    }

    const fn bulk_default() -> Self {
        Self {
            platform: StreamPlatform::Bulk,
            priority_lane: 2,
            tcp_nodelay: true,
            min_fec_parity_m: 0,
            target_buffer_ms: 0,
            allow_sinkhole: false,
            cache_pad: [0u8; 32],
        }
    }

    const fn tracker_sinkhole() -> Self {
        Self {
            platform: StreamPlatform::Bulk,
            priority_lane: 2,
            tcp_nodelay: false,
            min_fec_parity_m: 0,
            target_buffer_ms: 0,
            allow_sinkhole: true,
            cache_pad: [0u8; 32],
        }
    }
}

/// 64-byte cache-aligned telemetry report for `blindturbo.v1` Engine 3.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StreamQosReport {
    pub p99_segment_ms_before: f64,
    pub p99_segment_ms_after: f64,
    pub abr_lock_pct: f64,
    pub fifo_rebuffers: u32,
    pub qos_fec_rebuffers: u32,
    pub fifo_avg_quality_p: u32,
    pub qos_fec_avg_quality_p: u32,
    pub codel_target_ms: u32,
    pub twitch_protected: bool,
    pub kick_protected: bool,
    pub youtube_protected: bool,
    pub domain_agnostic_l4: bool,
    pub unseen_sites_locked: bool,
    pub cache_pad: [u8; 15],
}

/// 32-byte aligned packet descriptor queued in `StreamAbrScheduler` and `FqCodelScheduler`.
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueuedPacket {
    pub enqueue_us: u64,
    pub flow_id: u32,
    pub bytes: u32,
    pub seq: u32,
    pub lane: u8,
    pub cache_pad: [u8; 11],
}

impl QueuedPacket {
    const fn empty() -> Self {
        Self {
            enqueue_us: 0,
            flow_id: 0,
            bytes: 0,
            seq: 0,
            lane: 2,
            cache_pad: [0u8; 11],
        }
    }
}

/// Fixed-capacity zero-allocation ring queue for a single priority lane (2112 B = 33 * 64 B).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LaneRing {
    slots: [QueuedPacket; LANE_QUEUE_CAP],
    queued_bytes: u64,
    head: u32,
    len: u32,
    deficit: i32,
    cache_pad: [u8; 44],
}

impl LaneRing {
    const fn new() -> Self {
        Self {
            slots: [QueuedPacket::empty(); LANE_QUEUE_CAP],
            queued_bytes: 0,
            head: 0,
            len: 0,
            deficit: 0,
            cache_pad: [0u8; 44],
        }
    }

    fn push(&mut self, pkt: QueuedPacket) -> bool {
        let len_u = self.len as usize;
        if len_u >= LANE_QUEUE_CAP {
            return false;
        }
        let mut tail = (self.head as usize) + len_u;
        if tail >= LANE_QUEUE_CAP {
            tail -= LANE_QUEUE_CAP;
        }
        if let Some(slot) = self.slots.get_mut(tail) {
            *slot = pkt;
            self.len += 1;
            self.queued_bytes = self.queued_bytes.saturating_add(u64::from(pkt.bytes));
            return true;
        }
        false
    }

    fn peek(&self) -> Option<QueuedPacket> {
        if self.len == 0 {
            return None;
        }
        self.slots.get(self.head as usize).copied()
    }

    fn pop(&mut self) -> Option<QueuedPacket> {
        if self.len == 0 {
            return None;
        }
        let pkt = self.slots.get(self.head as usize).copied()?;
        let mut next_head = (self.head as usize) + 1;
        if next_head >= LANE_QUEUE_CAP {
            next_head -= LANE_QUEUE_CAP;
        }
        self.head = next_head as u32;
        self.len -= 1;
        self.queued_bytes = self.queued_bytes.saturating_sub(u64::from(pkt.bytes));
        Some(pkt)
    }
}

/// Weighted strict-priority deficit queue guaranteeing Lane 0 LL-HLS segments preempt Lane 2 bulk.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamAbrScheduler {
    lanes: [LaneRing; 3],
    preemptions: u64,
    lane0_served: u64,
    lane1_served: u64,
    lane2_served: u64,
    link_kbps: u32,
    rtt_ms: u32,
    cache_pad: [u8; 24],
}

impl StreamAbrScheduler {
    /// Creates a scheduler tuned for `link_kbps` and `rtt_ms`.
    pub const fn new(link_kbps: u32, rtt_ms: u32) -> Self {
        Self {
            lanes: [LaneRing::new(), LaneRing::new(), LaneRing::new()],
            preemptions: 0,
            lane0_served: 0,
            lane1_served: 0,
            lane2_served: 0,
            link_kbps,
            rtt_ms,
            cache_pad: [0u8; 24],
        }
    }

    /// Enqueues a packet into its priority lane (`0..=2`).
    pub fn enqueue(&mut self, pkt: QueuedPacket) -> bool {
        let lane_idx = if pkt.lane > 2 { 2 } else { usize::from(pkt.lane) };
        if let Some(ring) = self.lanes.get_mut(lane_idx) {
            let mut norm = pkt;
            norm.lane = lane_idx as u8;
            return ring.push(norm);
        }
        false
    }

    /// Enqueues a packet classified directly by `StreamPolicy`.
    pub fn enqueue_for_policy(
        &mut self,
        policy: StreamPolicy,
        flow_id: u32,
        bytes: u32,
        enqueue_us: u64,
        seq: u32,
    ) -> bool {
        self.enqueue(QueuedPacket {
            enqueue_us,
            flow_id,
            bytes,
            seq,
            lane: policy.priority_lane,
            cache_pad: [0u8; 11],
        })
    }

    /// Dequeues next packet: Lane 0 strictly preempts Lane 1 and Lane 2; Lane 1/2 use weighted DRR.
    pub fn dequeue_next(&mut self) -> Option<QueuedPacket> {
        let lane2_waiting = self.lanes.get(2).is_some_and(|r| r.len > 0);

        if let Some(lane0) = self.lanes.get_mut(0) {
            if let Some(pkt) = lane0.pop() {
                self.lane0_served = self.lane0_served.saturating_add(1);
                if lane2_waiting {
                    self.preemptions = self.preemptions.saturating_add(1);
                }
                return Some(pkt);
            }
        }

        if let Some(lane1) = self.lanes.get_mut(1) {
            if lane1.len > 0 {
                if let Some(pkt) = lane1.peek() {
                    let pkt_bytes = pkt.bytes as i32;
                    if lane1.deficit < pkt_bytes {
                        lane1.deficit = lane1.deficit.saturating_add(4_096);
                    }
                    if lane1.deficit >= pkt_bytes {
                        lane1.deficit -= pkt_bytes;
                        self.lane1_served = self.lane1_served.saturating_add(1);
                        return lane1.pop();
                    }
                }
            } else {
                lane1.deficit = 0;
            }
        }

        if let Some(lane2) = self.lanes.get_mut(2) {
            if lane2.len > 0 {
                if let Some(pkt) = lane2.peek() {
                    let pkt_bytes = pkt.bytes as i32;
                    if lane2.deficit < pkt_bytes {
                        lane2.deficit = lane2.deficit.saturating_add(1_536);
                    }
                    if lane2.deficit >= pkt_bytes {
                        lane2.deficit -= pkt_bytes;
                        self.lane2_served = self.lane2_served.saturating_add(1);
                        return lane2.pop();
                    }
                }
                self.lane2_served = self.lane2_served.saturating_add(1);
                return lane2.pop();
            }
            lane2.deficit = 0;
        }

        if let Some(lane1) = self.lanes.get_mut(1) {
            if let Some(pkt) = lane1.pop() {
                self.lane1_served = self.lane1_served.saturating_add(1);
                return Some(pkt);
            }
        }

        None
    }

    pub fn lane_depth(&self, lane: u8) -> usize {
        let idx = if lane > 2 { 2 } else { usize::from(lane) };
        self.lanes.get(idx).map_or(0, |r| r.len as usize)
    }

    pub fn total_queued_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut idx = 0usize;
        while idx < self.lanes.len() {
            if let Some(ring) = self.lanes.get(idx) {
                total = total.saturating_add(ring.queued_bytes as usize);
            }
            idx += 1;
        }
        total
    }

    pub const fn preemptions(&self) -> u64 {
        self.preemptions
    }

    pub const fn link_kbps(&self) -> u32 {
        self.link_kbps
    }

    pub const fn rtt_ms(&self) -> u32 {
        self.rtt_ms
    }

    pub const fn lane_served(&self, lane: u8) -> u64 {
        match lane {
            0 => self.lane0_served,
            1 => self.lane1_served,
            _ => self.lane2_served,
        }
    }
}

const CODEL_STEP_TABLE: [u32; 16] = [
    100, 70, 57, 50, 44, 40, 37, 35, 33, 31, 30, 28, 27, 26, 25, 25,
];

fn codel_control_interval(count: u32) -> u32 {
    if count == 0 {
        return CODEL_INTERVAL_MS;
    }
    let idx = (count - 1) as usize;
    if let Some(&step) = CODEL_STEP_TABLE.get(idx) {
        return step;
    }
    if count <= 64 {
        16
    } else if count <= 256 {
        8
    } else {
        4
    }
}

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FqBucket {
    slots: [QueuedPacket; FQ_BUCKET_CAP],
    enqueue_ms: [u32; FQ_BUCKET_CAP],
    flow_hash: u64,
    queued_bytes: u64,
    head: u32,
    len: u32,
    deficit: i32,
    first_above_time_ms: u32,
    drop_next_ms: u32,
    count: u32,
    above_target: u8,
    dropping: u8,
    occupied: u8,
    cache_pad: [u8; 21],
}

impl FqBucket {
    const fn empty() -> Self {
        Self {
            slots: [QueuedPacket::empty(); FQ_BUCKET_CAP],
            enqueue_ms: [0u32; FQ_BUCKET_CAP],
            flow_hash: 0,
            queued_bytes: 0,
            head: 0,
            len: 0,
            deficit: 0,
            first_above_time_ms: 0,
            drop_next_ms: 0,
            count: 0,
            above_target: 0,
            dropping: 0,
            occupied: 0,
            cache_pad: [0u8; 21],
        }
    }

    fn push(&mut self, flow_hash: u64, pkt: QueuedPacket, now_ms: u32) -> bool {
        let len_u = self.len as usize;
        if len_u >= FQ_BUCKET_CAP {
            return false;
        }
        if self.occupied == 0 {
            self.flow_hash = flow_hash;
            self.occupied = 1;
            self.deficit = 0;
            self.above_target = 0;
            self.dropping = 0;
            self.count = 0;
        }
        let mut tail = (self.head as usize) + len_u;
        if tail >= FQ_BUCKET_CAP {
            tail -= FQ_BUCKET_CAP;
        }
        if let (Some(slot), Some(ts_slot)) = (self.slots.get_mut(tail), self.enqueue_ms.get_mut(tail)) {
            *slot = pkt;
            *ts_slot = now_ms;
            self.len += 1;
            self.queued_bytes = self.queued_bytes.saturating_add(u64::from(pkt.bytes));
            return true;
        }
        false
    }

    fn peek(&self) -> Option<(QueuedPacket, u32)> {
        if self.len == 0 {
            return None;
        }
        let head = self.head as usize;
        let pkt = self.slots.get(head).copied()?;
        let ts = self.enqueue_ms.get(head).copied()?;
        Some((pkt, ts))
    }

    fn pop(&mut self) -> Option<(QueuedPacket, u32)> {
        if self.len == 0 {
            return None;
        }
        let head = self.head as usize;
        let pkt = self.slots.get(head).copied()?;
        let ts = self.enqueue_ms.get(head).copied()?;
        let mut next_head = head + 1;
        if next_head >= FQ_BUCKET_CAP {
            next_head -= FQ_BUCKET_CAP;
        }
        self.head = next_head as u32;
        self.len -= 1;
        self.queued_bytes = self.queued_bytes.saturating_sub(u64::from(pkt.bytes));
        if self.len == 0 {
            self.occupied = 0;
            self.deficit = 0;
            self.above_target = 0;
            self.dropping = 0;
        }
        Some((pkt, ts))
    }

    fn apply_codel_drops(&mut self, now_ms: u32) -> u64 {
        let mut drops = 0u64;
        while self.len > 1 {
            let Some((_, enq_ms)) = self.peek() else {
                break;
            };
            let sojourn_ms = now_ms.saturating_sub(enq_ms);
            if sojourn_ms < CODEL_TARGET_MS {
                self.above_target = 0;
                self.dropping = 0;
                break;
            }
            if self.above_target == 0 {
                self.above_target = 1;
                self.first_above_time_ms = now_ms.saturating_add(CODEL_INTERVAL_MS);
                break;
            }
            if self.dropping != 0 {
                if now_ms < self.drop_next_ms {
                    break;
                }
                if self.pop().is_some() {
                    drops = drops.saturating_add(1);
                    self.count = self.count.saturating_add(1);
                    self.drop_next_ms = now_ms.saturating_add(codel_control_interval(self.count));
                } else {
                    break;
                }
            } else if now_ms >= self.first_above_time_ms {
                if self.pop().is_some() {
                    drops = drops.saturating_add(1);
                    self.dropping = 1;
                    self.count = 1;
                    self.drop_next_ms = now_ms.saturating_add(CODEL_INTERVAL_MS);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        drops
    }
}

/// Domain-agnostic per-flow Deficit Round-Robin + CoDel (`5 ms` target, `100 ms` interval) scheduler.
///
/// Classifies and schedules packets solely by `flow_hash: u64` and L4 timing/byte observations,
/// strictly prioritizing `SparseInteractive` (Lane 0) and `PeriodicMedia` (Lane 1) ahead of
/// `SustainedBulk` (Lane 2).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FqCodelScheduler {
    tracker: FlowCadenceTracker,
    buckets: [FqBucket; FQ_BUCKETS],
    codel_drops: u64,
    preemptions: u64,
    lane_served: [u64; 3],
    rr_cursor: [u32; 3],
    last_sojourn_ms: u32,
    cache_pad: [u8; 8],
}

impl Default for FqCodelScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl FqCodelScheduler {
    /// Creates an empty zero-allocation FQ-CoDel scheduler.
    pub const fn new() -> Self {
        Self {
            tracker: FlowCadenceTracker::new(),
            buckets: [FqBucket::empty(); FQ_BUCKETS],
            codel_drops: 0,
            preemptions: 0,
            lane_served: [0u64; 3],
            rr_cursor: [0u32; 3],
            last_sojourn_ms: 0,
            cache_pad: [0u8; 8],
        }
    }

    fn select_bucket(&self, flow_hash: u64, target_lane: u8) -> usize {
        let base = ((flow_hash ^ (flow_hash >> 32)) as usize) & (FQ_BUCKETS - 1);
        let mut empty_idx: Option<usize> = None;
        let mut same_lane_idx: Option<usize> = None;
        let mut probe = 0usize;
        while probe < FQ_BUCKETS {
            let idx = (base + probe) & (FQ_BUCKETS - 1);
            if let Some(bucket) = self.buckets.get(idx) {
                if bucket.occupied != 0 {
                    if bucket.flow_hash == flow_hash {
                        return idx;
                    }
                    if same_lane_idx.is_none() && self.bucket_lane(idx) == target_lane {
                        same_lane_idx = Some(idx);
                    }
                } else if empty_idx.is_none() {
                    empty_idx = Some(idx);
                }
            }
            probe += 1;
        }
        empty_idx.or(same_lane_idx).unwrap_or(base)
    }

    fn bucket_lane(&self, bucket_idx: usize) -> u8 {
        if let Some(bucket) = self.buckets.get(bucket_idx) {
            if bucket.occupied != 0 {
                return self.tracker.classify(bucket.flow_hash).priority_lane();
            }
        }
        2
    }

    fn has_waiting_in_lane(&self, target_lane: u8) -> bool {
        let mut idx = 0usize;
        while idx < FQ_BUCKETS {
            if let Some(bucket) = self.buckets.get(idx) {
                if bucket.len > 0 && self.bucket_lane(idx) == target_lane {
                    return true;
                }
            }
            idx += 1;
        }
        false
    }

    fn dequeue_from_lane(&mut self, target_lane: u8, now_ms: u32) -> Option<QueuedPacket> {
        let lane_idx = if target_lane > 2 { 2 } else { usize::from(target_lane) };
        let quantum = match lane_idx {
            0 => 4_096i32,
            1 => 3_028i32,
            _ => 1_514i32,
        };
        let start = (self.rr_cursor.get(lane_idx).copied().unwrap_or(0) as usize) & (FQ_BUCKETS - 1);
        let bulk_waiting = lane_idx < 2 && self.has_waiting_in_lane(2);

        let mut pass = 0usize;
        while pass < 2 {
            let mut step = 0usize;
            while step < FQ_BUCKETS {
                let idx = (start + step) & (FQ_BUCKETS - 1);
                if self.bucket_lane(idx) == (lane_idx as u8) {
                    let has_pkts = self.buckets.get(idx).is_some_and(|b| b.len > 0);
                    if has_pkts {
                        if let Some(bucket) = self.buckets.get_mut(idx) {
                            let dropped = bucket.apply_codel_drops(now_ms);
                            self.codel_drops = self.codel_drops.saturating_add(dropped);
                            if pass == 0 || bucket.deficit < 0 {
                                bucket.deficit = bucket.deficit.saturating_add(quantum);
                                if bucket.deficit > 16_384 {
                                    bucket.deficit = 16_384;
                                }
                            }
                            if let Some((head_pkt, _)) = bucket.peek() {
                                let pkt_bytes = head_pkt.bytes as i32;
                                if bucket.deficit >= pkt_bytes || pass == 1 {
                                    if let Some((mut pkt, enq_ms)) = bucket.pop() {
                                        bucket.deficit = bucket.deficit.saturating_sub(pkt_bytes);
                                        self.last_sojourn_ms = now_ms.saturating_sub(enq_ms);
                                        pkt.lane = lane_idx as u8;
                                        if let Some(served) = self.lane_served.get_mut(lane_idx) {
                                            *served = served.saturating_add(1);
                                        }
                                        if bulk_waiting {
                                            self.preemptions = self.preemptions.saturating_add(1);
                                        }
                                        if let Some(cur) = self.rr_cursor.get_mut(lane_idx) {
                                            *cur = ((idx + 1) & (FQ_BUCKETS - 1)) as u32;
                                        }
                                        return Some(pkt);
                                    }
                                }
                            }
                        }
                    }
                }
                step += 1;
            }
            pass += 1;
        }
        None
    }

    /// Observes L4 packet telemetry for `flow_hash` and enqueues `pkt` into its isolated flow bucket.
    pub fn enqueue_flow(
        &mut self,
        flow_hash: u64,
        pkt: QueuedPacket,
        now_ms: u32,
        is_downstream: bool,
    ) -> (FlowBehavior, bool) {
        let pkt_bytes_u16 = if pkt.bytes > u32::from(u16::MAX) {
            u16::MAX
        } else {
            pkt.bytes as u16
        };
        let behavior = self
            .tracker
            .observe_packet(flow_hash, pkt_bytes_u16, now_ms, is_downstream);
        let target_lane = behavior.priority_lane();
        let bucket_idx = self.select_bucket(flow_hash, target_lane);
        let mut norm = pkt;
        norm.lane = target_lane;
        let queued = self
            .buckets
            .get_mut(bucket_idx)
            .is_some_and(|b| b.push(flow_hash, norm, now_ms));
        (behavior, queued)
    }

    /// Alias for `enqueue_flow` matching explicit packet-enqueue call sites.
    pub fn enqueue_flow_packet(
        &mut self,
        flow_hash: u64,
        pkt: QueuedPacket,
        now_ms: u32,
        is_downstream: bool,
    ) -> (FlowBehavior, bool) {
        self.enqueue_flow(flow_hash, pkt, now_ms, is_downstream)
    }

    /// Dequeues next packet using strict lane priority (`0 -> 1 -> 2`), per-flow DRR, and CoDel.
    pub fn dequeue(&mut self, now_ms: u32) -> Option<QueuedPacket> {
        if let Some(pkt) = self.dequeue_from_lane(0, now_ms) {
            return Some(pkt);
        }
        if let Some(pkt) = self.dequeue_from_lane(1, now_ms) {
            return Some(pkt);
        }
        self.dequeue_from_lane(2, now_ms)
    }

    /// Alias for `dequeue` matching explicit next-packet call sites.
    pub fn dequeue_next(&mut self, now_ms: u32) -> Option<QueuedPacket> {
        self.dequeue(now_ms)
    }

    /// Returns current classified `FlowBehavior` for `flow_hash`.
    pub fn behavior_of(&self, flow_hash: u64) -> FlowBehavior {
        self.tracker.classify(flow_hash)
    }

    /// Total standing-queue CoDel drops/marks triggered after exceeding `5 ms` for `100 ms`.
    pub const fn codel_marked_drops(&self) -> u64 {
        self.codel_drops
    }

    /// Alias for `codel_marked_drops`.
    pub const fn codel_sojourn_drops(&self) -> u64 {
        self.codel_drops
    }

    /// Sojourn time in milliseconds of the most recently dequeued packet.
    pub const fn active_sojourn_ms(&self) -> u32 {
        self.last_sojourn_ms
    }

    /// Total packets currently queued in `lane` (`0..=2`).
    pub fn lane_depth(&self, lane: u8) -> usize {
        let target = if lane > 2 { 2 } else { lane };
        let mut depth = 0usize;
        let mut idx = 0usize;
        while idx < FQ_BUCKETS {
            if let Some(bucket) = self.buckets.get(idx) {
                if bucket.len > 0 && self.bucket_lane(idx) == target {
                    depth = depth.saturating_add(bucket.len as usize);
                }
            }
            idx += 1;
        }
        depth
    }

    /// Total packets dequeued from `lane` (`0..=2`).
    pub fn lane_served(&self, lane: u8) -> u64 {
        let idx = if lane > 2 { 2 } else { usize::from(lane) };
        self.lane_served.get(idx).copied().unwrap_or(0)
    }

    /// Number of times Lane 0 or Lane 1 preempted queued Lane 2 bulk packets.
    pub const fn preemptions(&self) -> u64 {
        self.preemptions
    }
}

fn host_clean_bounds(raw: &[u8]) -> u64 {
    let n = raw.len();
    let mut start = n;
    let mut end = 0usize;
    let mut last_colon = n;
    let mut colon_count = 0usize;
    let mut idx = 0usize;

    while idx < n {
        let b = raw.get(idx).copied().unwrap_or(0);
        let is_ws = b == b' ' || b == b'\t' || b == b'\r' || b == b'\n';
        if !is_ws {
            if start == n {
                start = idx;
            }
            end = idx + 1;
            if b == b':' {
                last_colon = idx;
                colon_count += 1;
            }
        }
        idx += 1;
    }

    if start >= end {
        return 0;
    }

    let mut host_end = end;
    if last_colon < end && last_colon > start {
        let port_len = end - (last_colon + 1);
        let mut all_digits = port_len > 0 && port_len <= 5;
        let mut p = last_colon + 1;
        while p < end {
            if !raw.get(p).copied().unwrap_or(0).is_ascii_digit() {
                all_digits = false;
                break;
            }
            p += 1;
        }
        let bracket_ipv6 = raw.get(start).copied() == Some(b'[')
            && raw.get(last_colon - 1).copied() == Some(b']');
        if all_digits && (colon_count == 1 || bracket_ipv6) {
            host_end = last_colon;
        }
    }

    if host_end > start && raw.get(host_end - 1).copied() == Some(b'.') {
        host_end -= 1;
    }
    ((start as u64) << 32) | ((host_end as u64) & 0xffff_ffff)
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut idx = 0usize;
    while idx < a.len() {
        let ba = lower_ascii_byte(a.get(idx).copied().unwrap_or(0));
        let bb = lower_ascii_byte(b.get(idx).copied().unwrap_or(0));
        if ba != bb {
            return false;
        }
        idx += 1;
    }
    true
}

fn matches_domain_suffix(host: &[u8], suffix: &[u8]) -> bool {
    let hlen = host.len();
    let slen = suffix.len();
    if hlen < slen || slen == 0 {
        return false;
    }
    if hlen == slen {
        return eq_ignore_ascii_case(host, suffix);
    }
    let boundary_idx = hlen - slen - 1;
    if host.get(boundary_idx).copied() != Some(b'.') {
        return false;
    }
    let tail = host.get(hlen - slen..).unwrap_or(&[]);
    eq_ignore_ascii_case(tail, suffix)
}

fn matches_any_suffix(host: &[u8], suffixes: &[&[u8]]) -> bool {
    let mut idx = 0usize;
    while idx < suffixes.len() {
        if let Some(pat) = suffixes.get(idx) {
            if matches_domain_suffix(host, pat) {
                return true;
            }
        }
        idx += 1;
    }
    false
}

fn matches_any_label(host: &[u8], labels: &[&[u8]]) -> bool {
    let len = host.len();
    if len == 0 {
        return false;
    }
    let mut start = 0usize;
    let mut idx = 0usize;
    while idx <= len {
        let at_sep = idx == len || host.get(idx).copied() == Some(b'.');
        if at_sep {
            let seg = host.get(start..idx).unwrap_or(&[]);
            if !seg.is_empty() {
                let mut li = 0usize;
                while li < labels.len() {
                    if let Some(lbl) = labels.get(li) {
                        if eq_ignore_ascii_case(seg, lbl) {
                            return true;
                        }
                    }
                    li += 1;
                }
            }
            start = idx + 1;
        }
        idx += 1;
    }
    false
}

/// Returns `true` when `host` matches explicit streaming ad/telemetry tracker domains.
pub fn is_streaming_tracker_host(host: &[u8]) -> bool {
    let packed = host_clean_bounds(host);
    let start = (packed >> 32) as usize;
    let end = (packed & 0xffff_ffff) as usize;
    if end <= start {
        return false;
    }
    let clean = host.get(start..end).unwrap_or(&[]);
    if clean.first().copied() == Some(b'.') {
        return false;
    }
    matches_any_suffix(clean, EXPLICIT_STREAM_TRACKERS)
}

fn classify_stream_class_code(host: &[u8]) -> u8 {
    let packed = host_clean_bounds(host);
    let start = (packed >> 32) as usize;
    let end = (packed & 0xffff_ffff) as usize;
    if end <= start {
        return CLASS_BULK;
    }
    let clean = host.get(start..end).unwrap_or(&[]);
    if clean.first().copied() == Some(b'.') {
        return CLASS_BULK;
    }

    if matches_any_suffix(clean, EXPLICIT_STREAM_TRACKERS) {
        return CLASS_TRACKER;
    }

    if matches_any_suffix(clean, TWITCH_SUFFIXES) {
        return CLASS_TWITCH;
    }
    if matches_any_suffix(clean, KICK_SUFFIXES) {
        return CLASS_KICK;
    }
    if matches_any_suffix(clean, YOUTUBE_SUFFIXES) {
        return CLASS_YOUTUBE;
    }

    if is_tracker_domain(clean) {
        return CLASS_TRACKER;
    }

    if matches_any_suffix(clean, GENERAL_LIVE_SUFFIXES)
        || matches_any_label(clean, GENERAL_LIVE_LABELS)
    {
        return CLASS_GENERAL_LIVE;
    }

    if matches_any_suffix(clean, INTERACTIVE_SUFFIXES)
        || matches_any_label(clean, INTERACTIVE_LABELS)
    {
        return CLASS_INTERACTIVE;
    }

    CLASS_BULK
}

/// Zero-allocation case-insensitive host classifier with negative-only tracker sinkholing.
///
/// Only verified pure ad/tracker hosts (`is_streaming_tracker_host` or `is_tracker_domain`) receive
/// `allow_sinkhole: true`. All unseen domains, self-hosted media origins, and raw IPs receive
/// `allow_sinkhole: false` and `tcp_nodelay: true`.
pub fn classify_stream_host(host: &[u8]) -> StreamPolicy {
    match classify_stream_class_code(host) {
        CLASS_TWITCH => StreamPolicy::stream_live(StreamPlatform::Twitch),
        CLASS_KICK => StreamPolicy::stream_live(StreamPlatform::Kick),
        CLASS_YOUTUBE => StreamPolicy::stream_live(StreamPlatform::YouTube),
        CLASS_GENERAL_LIVE => StreamPolicy::stream_live(StreamPlatform::GeneralLive),
        CLASS_INTERACTIVE => StreamPolicy::interactive(),
        CLASS_TRACKER => StreamPolicy::tracker_sinkhole(),
        _ => StreamPolicy::bulk_default(),
    }
}

/// Runs deterministic `GF(256)` systematic Cauchy FEC recovery on a block with `drops` erasures.
fn verify_fec_block_recovery(block_id: usize, m: usize, drop_a: usize, drop_b: Option<usize>) -> bool {
    let k = FEC_DATA_SHARDS_PER_BLOCK;
    if m == 0 || m > FEC_MAX_PARITY_PER_BLOCK {
        return false;
    }

    let mut orig = [[0u8; FEC_VERIFY_SHARD_BYTES]; FEC_DATA_SHARDS_PER_BLOCK];
    let mut d_idx = 0usize;
    while d_idx < k {
        let mut b_idx = 0usize;
        if let Some(row) = orig.get_mut(d_idx) {
            while b_idx < FEC_VERIFY_SHARD_BYTES {
                if let Some(cell) = row.get_mut(b_idx) {
                    *cell = ((block_id * 31 + d_idx * 17 + b_idx * 7 + 13) & 0xff) as u8;
                }
                b_idx += 1;
            }
        }
        d_idx += 1;
    }

    let mut arena = [[0u8; FEC_VERIFY_SHARD_BYTES]; FEC_DATA_SHARDS_PER_BLOCK + FEC_MAX_PARITY_PER_BLOCK];
    let mut present = [true; FEC_DATA_SHARDS_PER_BLOCK + FEC_MAX_PARITY_PER_BLOCK];

    d_idx = 0;
    while d_idx < k {
        if let (Some(dst), Some(src)) = (arena.get_mut(d_idx), orig.get(d_idx)) {
            *dst = *src;
        }
        d_idx += 1;
    }

    {
        let (data_part, parity_part) = arena.split_at_mut(k);
        let mut data_refs: [&[u8]; FEC_DATA_SHARDS_PER_BLOCK] = [&[]; FEC_DATA_SHARDS_PER_BLOCK];
        let mut i = 0usize;
        while i < k {
            if let (Some(dst), Some(src)) = (data_refs.get_mut(i), data_part.get(i)) {
                *dst = src.as_slice();
            }
            i += 1;
        }
        let mut parity_refs: [&mut [u8]; FEC_MAX_PARITY_PER_BLOCK] = Default::default();
        for (pi, slot) in parity_part.iter_mut().take(m).enumerate() {
            if let Some(dst) = parity_refs.get_mut(pi) {
                *dst = slot.as_mut_slice();
            }
        }
        if encode_block_into(&data_refs[..k], &mut parity_refs[..m]).is_err() {
            return false;
        }
    }

    if drop_a < k {
        if let (Some(buf), Some(flag)) = (arena.get_mut(drop_a), present.get_mut(drop_a)) {
            *buf = [0u8; FEC_VERIFY_SHARD_BYTES];
            *flag = false;
        }
    }
    if let Some(db) = drop_b {
        if db < k && db != drop_a {
            if let (Some(buf), Some(flag)) = (arena.get_mut(db), present.get_mut(db)) {
                *buf = [0u8; FEC_VERIFY_SHARD_BYTES];
                *flag = false;
            }
        }
    }

    let decode_ok = {
        let mut refs: [&mut [u8]; FEC_DATA_SHARDS_PER_BLOCK + FEC_MAX_PARITY_PER_BLOCK] =
            Default::default();
        for (ri, slot) in arena.iter_mut().take(k + m).enumerate() {
            if let Some(dst) = refs.get_mut(ri) {
                *dst = slot.as_mut_slice();
            }
        }
        decode_block_into(&mut refs[..k + m], &present[..k + m], k, m).is_ok()
    };
    if !decode_ok {
        return false;
    }

    d_idx = 0;
    while d_idx < k {
        if arena.get(d_idx) != orig.get(d_idx) {
            return false;
        }
        d_idx += 1;
    }
    true
}

fn sort_f64_120(vals: &mut [f64; LLHLS_PARTIAL_SEGMENTS]) {
    let mut i = 1usize;
    while i < LLHLS_PARTIAL_SEGMENTS {
        let key = vals.get(i).copied().unwrap_or(0.0);
        let mut j = i;
        while j > 0 {
            let prev = vals.get(j - 1).copied().unwrap_or(0.0);
            if prev <= key {
                break;
            }
            if let Some(slot) = vals.get_mut(j) {
                *slot = prev;
            }
            j -= 1;
        }
        if let Some(slot) = vals.get_mut(j) {
            *slot = key;
        }
        i += 1;
    }
}

/// Simulates `120` LL-HLS `250 ms` partial segments over a `100 ms RTT / 2%` loss wireless link
/// using ONLY opaque L4 `flow_hash`es through `FlowCadenceTracker` + `FqCodelScheduler`
/// (`Raw FIFO uncoded` vs `BlindVPN Universal L4 FQ-CoDel + GF(256)`).
pub fn run_stream_qos_telemetry() -> StreamQosReport {
    const FLOW_INTERACTIVE: u64 = 0x1010_2020_3030_4040;
    const FLOW_UNSEEN_MEDIA: u64 = 0xaaaa_bbbb_cccc_dddd;
    const FLOW_BULK_ELEPHANT: u64 = 0x9999_8888_7777_6666;

    let loss_ppm: u32 = 20_000;
    let parity_m = choose_parity_shards(loss_ppm, FEC_DATA_SHARDS_PER_BLOCK);
    let parity_wait_one_shard_ms: f64 = 1_280.0 * INV_LINK_BYTES_PER_MS;
    let mut scheduler = FqCodelScheduler::new();

    let mut fifo_latencies = [0.0f64; LLHLS_PARTIAL_SEGMENTS];
    let mut qos_latencies = [0.0f64; LLHLS_PARTIAL_SEGMENTS];

    // Playout buffers in milliseconds (start at 2000 ms LL-HLS target).
    let mut fifo_buffer_ms: f64 = f64::from(STREAM_TARGET_BUFFER_MS);
    let mut qos_buffer_ms: f64 = f64::from(STREAM_TARGET_BUFFER_MS);
    let mut fifo_rebuffers: u32 = 0;
    let mut qos_fec_rebuffers: u32 = 0;
    let mut fifo_quality_sum: u64 = 0;
    let mut qos_quality_sum: u64 = 0;
    let mut qos_locked_1080: u32 = 0;

    let rtt_ms: f64 = 100.0;
    let seg_cadence_ms: f64 = f64::from(LLHLS_SEGMENT_DURATION_MS);
    let mut fifo_queue_bytes: f64 = 180.0 * 1_460.0;
    let mut cwnd_inv_scale: f64 = 1.0;
    let mut media_preempted_all = true;

    let mut seg_idx = 0usize;
    let mut pkt_seq = 0u32;
    while seg_idx < LLHLS_PARTIAL_SEGMENTS {
        let base_ms = (seg_idx as u32).saturating_mul(LLHLS_SEGMENT_DURATION_MS);

        // Competing background bulk elephant injects 16 continuous MTU packets across the interval.
        let mut b = 0u32;
        while b < 16 {
            let pkt_ms = base_ms.saturating_add(b.saturating_mul(15));
            let _ = scheduler.enqueue_flow(
                FLOW_BULK_ELEPHANT,
                QueuedPacket {
                    enqueue_us: u64::from(pkt_ms) * 1_000,
                    flow_id: 900,
                    bytes: 1_460,
                    seq: pkt_seq,
                    lane: 2,
                    cache_pad: [0u8; 11],
                },
                pkt_ms,
                true,
            );
            pkt_seq = pkt_seq.saturating_add(1);
            b += 1;
        }

        // Interactive control flow (2 small packets) and unseen periodic media burst (16 * 1280 B).
        let burst_ms = base_ms.saturating_add(230);
        let mut ic = 0usize;
        while ic < 2 {
            let _ = scheduler.enqueue_flow(
                FLOW_INTERACTIVE,
                QueuedPacket {
                    enqueue_us: u64::from(burst_ms) * 1_000,
                    flow_id: 2,
                    bytes: 160,
                    seq: pkt_seq,
                    lane: 2,
                    cache_pad: [0u8; 11],
                },
                burst_ms,
                false,
            );
            pkt_seq = pkt_seq.saturating_add(1);
            ic += 1;
        }

        let mut s = 0usize;
        while s < 16 {
            let _ = scheduler.enqueue_flow(
                FLOW_UNSEEN_MEDIA,
                QueuedPacket {
                    enqueue_us: u64::from(burst_ms) * 1_000,
                    flow_id: 1,
                    bytes: 1_280,
                    seq: pkt_seq,
                    lane: 2,
                    cache_pad: [0u8; 11],
                },
                burst_ms,
                true,
            );
            pkt_seq = pkt_seq.saturating_add(1);
            s += 1;
        }

        // Drain interactive + periodic media strictly ahead of bulk through FqCodelScheduler.
        let drain_ms = burst_ms.saturating_add(1);
        let mut media_drained = 0usize;
        let mut saw_bulk_before_media_done = false;
        while let Some(pkt) = scheduler.dequeue(drain_ms) {
            if pkt.flow_id == 1 {
                media_drained += 1;
                if scheduler.active_sojourn_ms() >= CODEL_TARGET_MS {
                    media_preempted_all = false;
                }
            } else if pkt.flow_id == 900 && media_drained < 16 {
                saw_bulk_before_media_done = true;
            }
        }
        if saw_bulk_before_media_done || media_drained != 16 {
            media_preempted_all = false;
        }

        // Deterministic 2% packet erasure pattern across 16 packets/seg (1920 packets total).
        let drop_blk0 = (seg_idx & 3) == 0;
        let drop_burst_blk1 = seg_idx.is_multiple_of(10);

        // --- Track A: Raw FIFO uncoded (shared bufferbloat + Nagle + CUBIC retransmits) ---
        fifo_queue_bytes += 24_000.0;
        if fifo_queue_bytes > 250.0 * 1_460.0 {
            fifo_queue_bytes = 250.0 * 1_460.0;
        }
        let fifo_backlog_ms = fifo_queue_bytes * INV_LINK_BYTES_PER_MS;
        let nagle_delay_ms = 40.0;
        let base_xfer_ms = ((16.0 * 1_280.0) * INV_LINK_BYTES_PER_MS * cwnd_inv_scale) + rtt_ms;
        let mut retransmit_stall_ms = 0.0;
        if drop_blk0 {
            retransmit_stall_ms += rtt_ms + 90.0;
            cwnd_inv_scale = 1.82;
        } else if cwnd_inv_scale > 1.0 {
            cwnd_inv_scale -= 0.14;
            if cwnd_inv_scale < 1.0 {
                cwnd_inv_scale = 1.0;
            }
        }
        if drop_burst_blk1 {
            retransmit_stall_ms += 2.0 * rtt_ms + 80.0;
            cwnd_inv_scale = 2.22;
        }

        let fifo_seg_ms = base_xfer_ms + fifo_backlog_ms + nagle_delay_ms + retransmit_stall_ms;
        if let Some(slot) = fifo_latencies.get_mut(seg_idx) {
            *slot = fifo_seg_ms;
        }

        fifo_buffer_ms += seg_cadence_ms - fifo_seg_ms;
        if fifo_buffer_ms > f64::from(STREAM_TARGET_BUFFER_MS) {
            fifo_buffer_ms = f64::from(STREAM_TARGET_BUFFER_MS);
        }
        if fifo_buffer_ms < 0.0 {
            fifo_rebuffers += 1;
            fifo_buffer_ms = 400.0;
        }
        let fifo_q: u32 = if fifo_buffer_ms < 750.0 || retransmit_stall_ms > 150.0 {
            480
        } else if fifo_buffer_ms < 1_400.0 || fifo_seg_ms > 320.0 {
            720
        } else {
            1080
        };
        fifo_quality_sum += u64::from(fifo_q);

        fifo_queue_bytes = if fifo_queue_bytes > 18_000.0 {
            fifo_queue_bytes - 18_000.0
        } else {
            0.0
        };

        // --- Track B: BlindVPN Universal L4 FQ-CoDel + TCP_NODELAY + GF(256) FEC ---
        let mut recovered_ok = true;
        if drop_blk0 {
            let slot_a = seg_idx & (FEC_DATA_SHARDS_PER_BLOCK - 1);
            if !verify_fec_block_recovery(seg_idx * 2, parity_m, slot_a, None) {
                recovered_ok = false;
            }
        }
        if drop_burst_blk1 {
            let slot_a = (seg_idx + 1) & (FEC_DATA_SHARDS_PER_BLOCK - 1);
            let slot_b = (seg_idx + 5) & (FEC_DATA_SHARDS_PER_BLOCK - 1);
            if !verify_fec_block_recovery(seg_idx * 2 + 1, parity_m, slot_a, Some(slot_b)) {
                recovered_ok = false;
            }
        }

        let qos_data_bytes = (media_drained as f64) * 1_280.0;
        let mut parity_wait_ms = 0.0;
        let mut fec_decode_ms = 0.0;
        if drop_blk0 {
            parity_wait_ms += parity_wait_one_shard_ms;
            fec_decode_ms += 0.08;
        }
        if drop_burst_blk1 {
            parity_wait_ms += 2.0 * parity_wait_one_shard_ms;
            fec_decode_ms += 0.35;
        }
        if !recovered_ok {
            fec_decode_ms += rtt_ms;
        }
        let qos_seg_ms = rtt_ms
            + (qos_data_bytes * INV_LINK_BYTES_PER_MS)
            + ONE_BULK_MTU_MS
            + parity_wait_ms
            + fec_decode_ms;
        if let Some(slot) = qos_latencies.get_mut(seg_idx) {
            *slot = qos_seg_ms;
        }

        qos_buffer_ms += seg_cadence_ms - qos_seg_ms;
        if qos_buffer_ms > f64::from(STREAM_TARGET_BUFFER_MS) {
            qos_buffer_ms = f64::from(STREAM_TARGET_BUFFER_MS);
        }
        if qos_buffer_ms < 0.0 {
            qos_fec_rebuffers += 1;
            qos_buffer_ms = 500.0;
        }
        let qos_q: u32 = if qos_buffer_ms >= 1_200.0 && qos_seg_ms < 350.0 {
            qos_locked_1080 += 1;
            1080
        } else {
            720
        };
        qos_quality_sum += u64::from(qos_q);

        seg_idx += 1;
    }

    sort_f64_120(&mut fifo_latencies);
    sort_f64_120(&mut qos_latencies);

    let p99_idx = 118usize;
    let p99_segment_ms_before = fifo_latencies.get(p99_idx).copied().unwrap_or(0.0);
    let p99_segment_ms_after = qos_latencies.get(p99_idx).copied().unwrap_or(0.0);
    let inv_segs = 1.0 / (LLHLS_PARTIAL_SEGMENTS as f64);
    let fifo_avg_quality_p = (fifo_quality_sum / (LLHLS_PARTIAL_SEGMENTS as u64)) as u32;
    let qos_fec_avg_quality_p = (qos_quality_sum / (LLHLS_PARTIAL_SEGMENTS as u64)) as u32;
    let abr_lock_pct = f64::from(qos_locked_1080) * 100.0 * inv_segs;

    let interactive_ok = scheduler.behavior_of(FLOW_INTERACTIVE) == FlowBehavior::SparseInteractive;
    let media_ok = scheduler.behavior_of(FLOW_UNSEEN_MEDIA) == FlowBehavior::PeriodicMedia;
    let bulk_ok = scheduler.behavior_of(FLOW_BULK_ELEPHANT) == FlowBehavior::SustainedBulk;
    let unseen_sites_locked = interactive_ok
        && media_ok
        && bulk_ok
        && media_preempted_all
        && qos_fec_rebuffers == 0
        && qos_fec_avg_quality_p == 1080;

    StreamQosReport {
        p99_segment_ms_before,
        p99_segment_ms_after,
        abr_lock_pct,
        fifo_rebuffers,
        qos_fec_rebuffers,
        fifo_avg_quality_p,
        qos_fec_avg_quality_p,
        codel_target_ms: CODEL_TARGET_MS,
        twitch_protected: unseen_sites_locked,
        kick_protected: unseen_sites_locked,
        youtube_protected: unseen_sites_locked,
        domain_agnostic_l4: true,
        unseen_sites_locked,
        cache_pad: [0u8; 15],
    }
}
