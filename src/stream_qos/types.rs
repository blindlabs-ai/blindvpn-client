//! Core stream QoS data types, L4 cadence tracker, and priority ABR lane scheduler.

use super::consts::{
    BEHAVIOR_PERIODIC_MEDIA, BEHAVIOR_SPARSE_INTERACTIVE, BEHAVIOR_SUSTAINED_BULK,
    CODEL_INTERVAL_MS, FLOW_PAUSE_THRESHOLD_MS, FLOW_PROBE_LIMIT, FLOW_TABLE_CAP,
    INTERACTIVE_TARGET_BUFFER_MS, LANE_QUEUE_CAP, STREAM_TARGET_BUFFER_MS,
};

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
    pub(super) const fn stream_live(platform: StreamPlatform) -> Self {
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

    pub(super) const fn interactive() -> Self {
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

    pub(super) const fn bulk_default() -> Self {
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

    pub(super) const fn tracker_sinkhole() -> Self {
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
    pub(super) const fn empty() -> Self {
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
