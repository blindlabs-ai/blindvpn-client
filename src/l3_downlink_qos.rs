#![forbid(unsafe_code)]

//! Per-5-tuple strict-FIFO DRR++ sparse-flow boost and CoDel sojourn L3 QoS pacer.
//!
//! Designed for zero hot-path heap allocations after construction, 100% `wasm32`
//! compatibility, strict intra-flow FIFO ordering, and RFC 1624 checksum-safe
//! IPv4/IPv6 ECN CE congestion marking.

pub const FQ_BUCKETS: usize = 256;
pub const QUANTUM_BYTES: usize = 1_500;
pub const SPARSE_BACKLOG_LIMIT_BYTES: u32 = 3_000;
pub const CODEL_TARGET_US: u64 = 5_000;
pub const CODEL_INTERVAL_US: u64 = 100_000;
pub const DEFAULT_MAX_QUEUED_BYTES: usize = 262_144;

const FLOW_BUCKETS: usize = 1_024;
const SESSION_BUCKETS: usize = 1_024;
const PROBE_LIMIT: usize = 32;
const PREALLOC_SLOTS: usize = 512;
const MAX_SLOTS: usize = 2_048;
const SLOT_INIT_CAP: usize = 1_600;
const NONE_IDX: u32 = u32::MAX;
const NONE_FLOW: u16 = u16::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowTuple {
    pub ip_ver: u8,
    pub proto: u8,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnqueueOutcome {
    pub accepted: bool,
    pub flow_hash: u32,
    pub bucket: u16,
    pub sparse_flow: bool,
    pub dropped_on_cap: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DequeueMeta {
    pub flow_hash: u32,
    pub bucket: u16,
    pub len: usize,
    pub sojourn_us: u64,
    pub sparse_boosted: bool,
    pub ecn_marked: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QosPacerStats {
    pub enqueued: u64,
    pub dequeued: u64,
    pub sparse_boosted: u64,
    pub codel_ecn_marked: u64,
    pub codel_dropped: u64,
    pub max_sojourn_us: u64,
    pub queued_bytes: usize,
    pub danger_activations: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowListState {
    Idle,
    NewFlows,
    OldFlows,
}

#[derive(Debug, Clone, Copy, Default)]
struct CodelState {
    first_above_time_us: u64,
    drop_next_us: u64,
    count: u32,
    last_count: u32,
    dropping: bool,
}

#[derive(Debug, Clone, Copy)]
struct BucketState {
    head: u32,
    tail: u32,
    pkt_count: u32,
    queued_bytes: u32,
    deficit: i32,
    session_deficit: i32,
    flow_hash: u32,
    session_id: u64,
    session_idx: u16,
    prev_in_session: u16,
    next_in_session: u16,
    list_state: FlowListState,
    in_new_ring: bool,
    in_old_ring: bool,
    in_session_queue: bool,
    codel: CodelState,
}

impl BucketState {
    const fn empty() -> Self {
        Self {
            head: NONE_IDX,
            tail: NONE_IDX,
            pkt_count: 0,
            queued_bytes: 0,
            deficit: 0,
            session_deficit: 0,
            flow_hash: 0,
            session_id: 0,
            session_idx: 0,
            prev_in_session: NONE_FLOW,
            next_in_session: NONE_FLOW,
            list_state: FlowListState::Idle,
            in_new_ring: false,
            in_old_ring: false,
            in_session_queue: false,
            codel: CodelState {
                first_above_time_us: 0,
                drop_next_us: 0,
                count: 0,
                last_count: 0,
                dropping: false,
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SessionState {
    session_id: u64,
    pkt_count: u32,
    queued_bytes: u32,
    deficit: i32,
    list_state: FlowListState,
    in_new_ring: bool,
    in_old_ring: bool,
    flow_head: u16,
    flow_tail: u16,
}

impl SessionState {
    const fn empty() -> Self {
        Self {
            session_id: 0,
            pkt_count: 0,
            queued_bytes: 0,
            deficit: 0,
            list_state: FlowListState::Idle,
            in_new_ring: false,
            in_old_ring: false,
            flow_head: NONE_FLOW,
            flow_tail: NONE_FLOW,
        }
    }
}

#[derive(Debug, Clone)]
struct PacketSlot {
    data: Vec<u8>,
    enqueue_us: u64,
    next: u32,
    flow_hash: u32,
    sparse_protected: bool,
}

#[derive(Debug, Clone)]
struct IndexRing {
    buf: Vec<u16>,
    head: usize,
    tail: usize,
    len: usize,
    cap: usize,
}

impl IndexRing {
    fn new(cap: usize) -> Self {
        debug_assert!(cap.is_power_of_two() && cap > 0);
        Self {
            buf: vec![0u16; cap],
            head: 0,
            tail: 0,
            len: 0,
            cap,
        }
    }

    fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    fn push_back(&mut self, val: u16) -> bool {
        if self.len >= self.cap {
            return false;
        }
        self.buf[self.tail] = val;
        self.tail = (self.tail + 1) & (self.cap - 1);
        self.len += 1;
        true
    }

    fn pop_front(&mut self) -> Option<u16> {
        if self.len == 0 {
            return None;
        }
        let val = self.buf[self.head];
        self.head = (self.head + 1) & (self.cap - 1);
        self.len -= 1;
        Some(val)
    }
}

#[inline(always)]
fn fnv_mix_u32(mut h: u32, val: u32) -> u32 {
    h ^= val;
    h = h.wrapping_mul(0x0100_0193);
    h
}

#[inline(always)]
fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

/// Extracts the inner IPv4/IPv6 5-tuple and returns `(tuple, sparse_protected)`.
pub fn extract_flow_tuple(ip_pkt: &[u8]) -> (FlowTuple, bool) {
    let mut tuple = FlowTuple {
        ip_ver: 0,
        proto: 0,
        src_ip: [0u8; 16],
        dst_ip: [0u8; 16],
        src_port: 0,
        dst_port: 0,
    };
    if ip_pkt.is_empty() {
        return (tuple, false);
    }
    let ver = ip_pkt[0] >> 4;
    if ver == 4 && ip_pkt.len() >= 20 {
        let ihl = usize::from(ip_pkt[0] & 0x0f) * 4;
        if ihl < 20 || ihl > ip_pkt.len() {
            return (tuple, false);
        }
        tuple.ip_ver = 4;
        tuple.proto = ip_pkt[9];
        tuple.src_ip[12..16].copy_from_slice(&ip_pkt[12..16]);
        tuple.dst_ip[12..16].copy_from_slice(&ip_pkt[16..20]);
        let frag_off = u16::from_be_bytes([ip_pkt[6], ip_pkt[7]]) & 0x1fff;
        let has_ports = frag_off == 0
            && (tuple.proto == 6 || tuple.proto == 17 || tuple.proto == 132)
            && ip_pkt.len() >= ihl + 4;
        if has_ports {
            tuple.src_port = u16::from_be_bytes([ip_pkt[ihl], ip_pkt[ihl + 1]]);
            tuple.dst_port = u16::from_be_bytes([ip_pkt[ihl + 2], ip_pkt[ihl + 3]]);
        }
        let is_dns = tuple.proto == 17 && (tuple.src_port == 53 || tuple.dst_port == 53);
        let is_icmp = tuple.proto == 1;
        let is_tcp_syn = tuple.proto == 6
            && frag_off == 0
            && ip_pkt.len() >= ihl + 14
            && (ip_pkt[ihl + 13] & 0x02) != 0;
        let sparse = ip_pkt.len() <= 200 && (is_dns || is_icmp || is_tcp_syn);
        return (tuple, sparse);
    }
    if ver == 6 && ip_pkt.len() >= 40 {
        tuple.ip_ver = 6;
        let mut next_hdr = ip_pkt[6];
        let mut off = 40usize;
        for _ in 0..4 {
            match next_hdr {
                0 | 43 | 60 => {
                    if off + 2 > ip_pkt.len() {
                        break;
                    }
                    let hdr_len = (usize::from(ip_pkt[off + 1]) + 1) * 8;
                    if off + hdr_len > ip_pkt.len() {
                        break;
                    }
                    next_hdr = ip_pkt[off];
                    off += hdr_len;
                }
                44 => {
                    if off + 8 > ip_pkt.len() {
                        break;
                    }
                    next_hdr = ip_pkt[off];
                    off += 8;
                }
                _ => break,
            }
        }
        tuple.proto = next_hdr;
        tuple.src_ip.copy_from_slice(&ip_pkt[8..24]);
        tuple.dst_ip.copy_from_slice(&ip_pkt[24..40]);
        let has_ports =
            (tuple.proto == 6 || tuple.proto == 17 || tuple.proto == 132) && ip_pkt.len() >= off + 4;
        if has_ports {
            tuple.src_port = u16::from_be_bytes([ip_pkt[off], ip_pkt[off + 1]]);
            tuple.dst_port = u16::from_be_bytes([ip_pkt[off + 2], ip_pkt[off + 3]]);
        }
        let is_dns = tuple.proto == 17 && (tuple.src_port == 53 || tuple.dst_port == 53);
        let is_icmp6 = tuple.proto == 58;
        let is_tcp_syn =
            tuple.proto == 6 && ip_pkt.len() >= off + 14 && (ip_pkt[off + 13] & 0x02) != 0;
        let sparse = ip_pkt.len() <= 200 && (is_dns || is_icmp6 || is_tcp_syn);
        return (tuple, sparse);
    }
    (tuple, false)
}

/// Computes a deterministic 32-bit flow hash from an inner IPv4/IPv6 packet's 5-tuple.
pub fn extract_flow_hash(ip_pkt: &[u8]) -> u32 {
    let (t, _) = extract_flow_tuple(ip_pkt);
    hash_flow_tuple(&t)
}

/// Extracts a canonical 32-bit subscriber session key symmetrically across
/// downlink and uplink tunnel packets (`10.66.x.y` and `fd66:b11d::` share the
/// same canonical key for dual-stack hosts).
pub fn extract_session_key(ip_pkt: &[u8]) -> u32 {
    let (t, _) = extract_flow_tuple(ip_pkt);
    let fh = hash_flow_tuple(&t);
    extract_session_key_from_tuple(&t, fh).0
}

fn extract_session_key_from_tuple(t: &FlowTuple, flow_hash: u32) -> (u32, u64) {
    if t.ip_ver == 4 {
        let src = [t.src_ip[12], t.src_ip[13], t.src_ip[14], t.src_ip[15]];
        let dst = [t.dst_ip[12], t.dst_ip[13], t.dst_ip[14], t.dst_ip[15]];
        let src_pool = src[0] == 10 && src[1] == 66;
        let dst_pool = dst[0] == 10 && dst[1] == 66;
        if dst_pool && !src_pool {
            let key = (u32::from(dst[2]) << 8) | u32::from(dst[3]);
            return (key, u64::from(key));
        }
        if src_pool && !dst_pool {
            let key = (u32::from(src[2]) << 8) | u32::from(src[3]);
            return (key, u64::from(key));
        }
        if dst_pool && src_pool {
            let gw = [10u8, 66, 0, 1];
            let picked = if dst == gw && src != gw { src } else { dst };
            let key = (u32::from(picked[2]) << 8) | u32::from(picked[3]);
            return (key, u64::from(key));
        }
        return (flow_hash, (1u64 << 32) | u64::from(flow_hash));
    }
    if t.ip_ver == 6 {
        const V6_POOL_PREFIX: [u8; 8] = [0xfd, 0x66, 0xb1, 0x1d, 0, 0, 0, 0];
        let src_pool = t.src_ip[0..8] == V6_POOL_PREFIX;
        let dst_pool = t.dst_ip[0..8] == V6_POOL_PREFIX;
        if dst_pool && !src_pool {
            let key = u32::from_be_bytes([t.dst_ip[12], t.dst_ip[13], t.dst_ip[14], t.dst_ip[15]]);
            return (key, u64::from(key));
        }
        if src_pool && !dst_pool {
            let key = u32::from_be_bytes([t.src_ip[12], t.src_ip[13], t.src_ip[14], t.src_ip[15]]);
            return (key, u64::from(key));
        }
        if dst_pool && src_pool {
            let gw_tail = [0u8, 0, 0, 0, 0, 0, 0, 1];
            let src_gw = t.src_ip[8..16] == gw_tail;
            let dst_gw = t.dst_ip[8..16] == gw_tail;
            let picked = if dst_gw && !src_gw { &t.src_ip } else { &t.dst_ip };
            let key = u32::from_be_bytes([picked[12], picked[13], picked[14], picked[15]]);
            return (key, u64::from(key));
        }
        return (flow_hash, (1u64 << 32) | u64::from(flow_hash));
    }
    (flow_hash, (1u64 << 32) | u64::from(flow_hash))
}

fn hash_flow_tuple(t: &FlowTuple) -> u32 {
    let mut h = 0x811c_9dc5u32;
    h = fnv_mix_u32(h, (u32::from(t.ip_ver) << 8) | u32::from(t.proto));
    for chunk in t.src_ip.chunks_exact(4) {
        h = fnv_mix_u32(
            h,
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
        );
    }
    for chunk in t.dst_ip.chunks_exact(4) {
        h = fnv_mix_u32(
            h,
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
        );
    }
    h = fnv_mix_u32(h, (u32::from(t.src_port) << 16) | u32::from(t.dst_port));
    fmix32(h)
}

#[inline(always)]
fn rfc1624_update_u16(old_sum: u16, old_w: u16, new_w: u16) -> u16 {
    let mut acc = u32::from(!old_sum) + u32::from(!old_w) + u32::from(new_w);
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Attempts to mark IPv4/IPv6 ECN Congestion Experienced (`CE`, `0b11`) on
/// `ECT(0)`/`ECT(1)` packets. Updates IPv4 header checksum per RFC 1624.
/// Returns `true` only if the ECN field transitioned from `ECT(0)`/`ECT(1)` to `CE`.
pub fn try_mark_ip_ecn_ce(pkt: &mut [u8]) -> bool {
    if pkt.is_empty() {
        return false;
    }
    let ver = pkt[0] >> 4;
    if ver == 4 && pkt.len() >= 20 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        if ihl < 20 || ihl > pkt.len() {
            return false;
        }
        let ecn = pkt[1] & 0x03;
        if ecn != 0x01 && ecn != 0x02 {
            return false;
        }
        let old_b1 = pkt[1];
        let new_b1 = old_b1 | 0x03;
        pkt[1] = new_b1;
        let old_w = u16::from_be_bytes([pkt[0], old_b1]);
        let new_w = u16::from_be_bytes([pkt[0], new_b1]);
        let old_sum = u16::from_be_bytes([pkt[10], pkt[11]]);
        let new_sum = rfc1624_update_u16(old_sum, old_w, new_w);
        pkt[10..12].copy_from_slice(&new_sum.to_be_bytes());
        return true;
    }
    if ver == 6 && pkt.len() >= 40 {
        let ecn = (pkt[1] >> 4) & 0x03;
        if ecn != 0x01 && ecn != 0x02 {
            return false;
        }
        pkt[1] |= 0x30;
        return true;
    }
    false
}

fn is_ip_ecn_capable(pkt: &[u8]) -> bool {
    if pkt.is_empty() {
        return false;
    }
    let ver = pkt[0] >> 4;
    if ver == 4 && pkt.len() >= 20 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        return ihl >= 20 && ihl <= pkt.len() && (pkt[1] & 0x03) != 0;
    }
    if ver == 6 && pkt.len() >= 40 {
        return ((pkt[1] >> 4) & 0x03) != 0;
    }
    false
}

fn int_sqrt_u32(n: u32) -> u32 {
    if n <= 1 {
        return 1;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    if x == 0 {
        1
    } else {
        x
    }
}

/// Per-5-tuple strict-FIFO DRR++ + danger-gated per-session hierarchical DRR
/// + CoDel sojourn AQM pacer (`1,024` flow buckets, `1,024` session buckets).
pub struct L3FlowFairPacer {
    buckets: Vec<BucketState>,
    sessions: Vec<SessionState>,
    new_flows: IndexRing,
    old_flows: IndexRing,
    new_sessions: IndexRing,
    old_sessions: IndexRing,
    slots: Vec<PacketSlot>,
    free_slots: Vec<u32>,
    max_queued_bytes: usize,
    target_us: u64,
    interval_us: u64,
    queued_bytes: usize,
    queued_packets: usize,
    danger_active: bool,
    stats: QosPacerStats,
}

impl Default for L3FlowFairPacer {
    fn default() -> Self {
        Self::new()
    }
}

impl L3FlowFairPacer {
    pub fn new() -> Self {
        Self::with_config(DEFAULT_MAX_QUEUED_BYTES, CODEL_TARGET_US, CODEL_INTERVAL_US)
    }

    pub fn with_config(max_queued_bytes: usize, target_us: u64, interval_us: u64) -> Self {
        let mut slots = Vec::with_capacity(MAX_SLOTS);
        let mut free_slots = Vec::with_capacity(MAX_SLOTS);
        for idx in 0..PREALLOC_SLOTS {
            slots.push(PacketSlot {
                data: Vec::with_capacity(SLOT_INIT_CAP),
                enqueue_us: 0,
                next: NONE_IDX,
                flow_hash: 0,
                sparse_protected: false,
            });
            free_slots.push(idx as u32);
        }
        Self {
            buckets: vec![BucketState::empty(); FLOW_BUCKETS],
            sessions: vec![SessionState::empty(); SESSION_BUCKETS],
            new_flows: IndexRing::new(FLOW_BUCKETS),
            old_flows: IndexRing::new(FLOW_BUCKETS),
            new_sessions: IndexRing::new(SESSION_BUCKETS),
            old_sessions: IndexRing::new(SESSION_BUCKETS),
            slots,
            free_slots,
            max_queued_bytes,
            target_us,
            interval_us,
            queued_bytes: 0,
            queued_packets: 0,
            danger_active: false,
            stats: QosPacerStats::default(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.queued_packets == 0
    }

    pub fn queued_packets(&self) -> usize {
        self.queued_packets
    }

    pub fn is_danger_active(&self) -> bool {
        self.danger_active
    }

    pub fn stats(&self) -> QosPacerStats {
        let mut s = self.stats;
        s.queued_bytes = self.queued_bytes;
        s
    }

    #[inline(always)]
    fn is_high_occupancy(&self) -> bool {
        self.max_queued_bytes > 0
            && self.queued_bytes.saturating_mul(4) >= self.max_queued_bytes.saturating_mul(3)
    }

    #[inline(always)]
    fn is_low_occupancy(&self) -> bool {
        self.queued_bytes.saturating_mul(4) <= self.max_queued_bytes
    }

    fn find_or_alloc_flow_bucket(&mut self, session_id: u64, flow_hash: u32) -> usize {
        let base = (flow_hash as usize) & (FLOW_BUCKETS - 1);
        let mut first_free = None;
        for step in 0..PROBE_LIMIT {
            let idx = (base + step) & (FLOW_BUCKETS - 1);
            let b = &self.buckets[idx];
            let busy = b.pkt_count > 0
                || b.list_state != FlowListState::Idle
                || b.in_new_ring
                || b.in_old_ring
                || b.in_session_queue;
            if busy {
                if b.flow_hash == flow_hash && b.session_id == session_id {
                    return idx;
                }
            } else if first_free.is_none() {
                first_free = Some(idx);
            }
        }
        let chosen = if let Some(idx) = first_free {
            idx
        } else {
            let mut free_any = None;
            for step in PROBE_LIMIT..FLOW_BUCKETS {
                let idx = (base + step) & (FLOW_BUCKETS - 1);
                let b = &self.buckets[idx];
                if b.pkt_count == 0
                    && b.list_state == FlowListState::Idle
                    && !b.in_new_ring
                    && !b.in_old_ring
                    && !b.in_session_queue
                {
                    free_any = Some(idx);
                    break;
                }
            }
            free_any.unwrap_or(base)
        };
        let b = &mut self.buckets[chosen];
        if b.pkt_count == 0
            && b.list_state == FlowListState::Idle
            && !b.in_new_ring
            && !b.in_old_ring
            && !b.in_session_queue
        {
            b.flow_hash = flow_hash;
            b.session_id = session_id;
            b.deficit = 0;
            b.session_deficit = 0;
            b.codel = CodelState::default();
        }
        chosen
    }

    fn find_or_alloc_session_bucket(&mut self, session_id: u64) -> usize {
        let lo = session_id as u32;
        let hi = (session_id >> 32) as u32;
        let base = (fmix32(lo ^ hi) as usize) & (SESSION_BUCKETS - 1);
        let mut first_free = None;
        for step in 0..PROBE_LIMIT {
            let idx = (base + step) & (SESSION_BUCKETS - 1);
            let s = &self.sessions[idx];
            let busy = s.pkt_count > 0
                || s.list_state != FlowListState::Idle
                || s.in_new_ring
                || s.in_old_ring
                || s.flow_head != NONE_FLOW;
            if busy {
                if s.session_id == session_id {
                    return idx;
                }
            } else if first_free.is_none() {
                first_free = Some(idx);
            }
        }
        let chosen = if let Some(idx) = first_free {
            idx
        } else {
            let mut free_any = None;
            for step in PROBE_LIMIT..SESSION_BUCKETS {
                let idx = (base + step) & (SESSION_BUCKETS - 1);
                let s = &self.sessions[idx];
                if s.pkt_count == 0
                    && s.list_state == FlowListState::Idle
                    && !s.in_new_ring
                    && !s.in_old_ring
                    && s.flow_head == NONE_FLOW
                {
                    free_any = Some(idx);
                    break;
                }
            }
            free_any.unwrap_or(base)
        };
        let s = &mut self.sessions[chosen];
        if s.pkt_count == 0
            && s.list_state == FlowListState::Idle
            && !s.in_new_ring
            && !s.in_old_ring
            && s.flow_head == NONE_FLOW
        {
            s.session_id = session_id;
            s.deficit = 0;
        }
        chosen
    }

    fn link_flow_to_session_tail(&mut self, b_idx: usize, s_idx: usize) {
        if self.buckets[b_idx].in_session_queue {
            return;
        }
        let tail = self.sessions[s_idx].flow_tail;
        self.buckets[b_idx].prev_in_session = tail;
        self.buckets[b_idx].next_in_session = NONE_FLOW;
        if tail == NONE_FLOW {
            self.sessions[s_idx].flow_head = b_idx as u16;
        } else {
            self.buckets[usize::from(tail)].next_in_session = b_idx as u16;
        }
        self.sessions[s_idx].flow_tail = b_idx as u16;
        self.buckets[b_idx].in_session_queue = true;
    }

    fn link_flow_to_session_head(&mut self, b_idx: usize, s_idx: usize) {
        if self.buckets[b_idx].in_session_queue {
            return;
        }
        let head = self.sessions[s_idx].flow_head;
        self.buckets[b_idx].prev_in_session = NONE_FLOW;
        self.buckets[b_idx].next_in_session = head;
        if head == NONE_FLOW {
            self.sessions[s_idx].flow_tail = b_idx as u16;
        } else {
            self.buckets[usize::from(head)].prev_in_session = b_idx as u16;
        }
        self.sessions[s_idx].flow_head = b_idx as u16;
        self.buckets[b_idx].in_session_queue = true;
    }

    fn unlink_flow_from_session(&mut self, b_idx: usize, s_idx: usize) {
        if !self.buckets[b_idx].in_session_queue {
            return;
        }
        let prev = self.buckets[b_idx].prev_in_session;
        let next = self.buckets[b_idx].next_in_session;
        if prev == NONE_FLOW {
            self.sessions[s_idx].flow_head = next;
        } else {
            self.buckets[usize::from(prev)].next_in_session = next;
        }
        if next == NONE_FLOW {
            self.sessions[s_idx].flow_tail = prev;
        } else {
            self.buckets[usize::from(next)].prev_in_session = prev;
        }
        self.buckets[b_idx].prev_in_session = NONE_FLOW;
        self.buckets[b_idx].next_in_session = NONE_FLOW;
        self.buckets[b_idx].in_session_queue = false;
    }

    fn alloc_slot(&mut self, ip_pkt: &[u8], now_us: u64, flow_hash: u32, sparse: bool) -> Option<u32> {
        if let Some(idx) = self.free_slots.pop() {
            let slot = &mut self.slots[idx as usize];
            slot.data.clear();
            slot.data.extend_from_slice(ip_pkt);
            slot.enqueue_us = now_us;
            slot.next = NONE_IDX;
            slot.flow_hash = flow_hash;
            slot.sparse_protected = sparse;
            return Some(idx);
        }
        if self.slots.len() >= MAX_SLOTS {
            return None;
        }
        let idx = self.slots.len() as u32;
        let cap = if ip_pkt.len() > SLOT_INIT_CAP {
            ip_pkt.len()
        } else {
            SLOT_INIT_CAP
        };
        let mut data = Vec::with_capacity(cap);
        data.extend_from_slice(ip_pkt);
        self.slots.push(PacketSlot {
            data,
            enqueue_us: now_us,
            next: NONE_IDX,
            flow_hash,
            sparse_protected: sparse,
        });
        Some(idx)
    }

    fn free_slot(&mut self, idx: u32) {
        self.slots[idx as usize].data.clear();
        self.slots[idx as usize].next = NONE_IDX;
        self.free_slots.push(idx);
    }

    fn pop_bucket_head(&mut self, b_idx: usize) -> Option<u32> {
        let head = self.buckets[b_idx].head;
        if head == NONE_IDX {
            return None;
        }
        let next = self.slots[head as usize].next;
        let pkt_len = self.slots[head as usize].data.len();
        self.buckets[b_idx].head = next;
        if next == NONE_IDX {
            self.buckets[b_idx].tail = NONE_IDX;
        }
        self.buckets[b_idx].pkt_count = self.buckets[b_idx].pkt_count.saturating_sub(1);
        self.buckets[b_idx].queued_bytes =
            self.buckets[b_idx].queued_bytes.saturating_sub(pkt_len as u32);
        let s_idx = usize::from(self.buckets[b_idx].session_idx);
        self.sessions[s_idx].pkt_count = self.sessions[s_idx].pkt_count.saturating_sub(1);
        self.sessions[s_idx].queued_bytes =
            self.sessions[s_idx].queued_bytes.saturating_sub(pkt_len as u32);
        if self.buckets[b_idx].pkt_count == 0 {
            self.unlink_flow_from_session(b_idx, s_idx);
        }
        self.queued_packets = self.queued_packets.saturating_sub(1);
        self.queued_bytes = self.queued_bytes.saturating_sub(pkt_len);
        Some(head)
    }

    fn drop_from_fattest_bucket(&mut self) -> bool {
        let mut max_sess_bytes = 0u32;
        let mut max_sess_idx = None;
        for (idx, s) in self.sessions.iter().enumerate() {
            if s.pkt_count > 0 && s.queued_bytes > max_sess_bytes {
                max_sess_bytes = s.queued_bytes;
                max_sess_idx = Some(idx);
            }
        }
        let mut max_bytes = 0u32;
        let mut max_idx = None;
        if let Some(s_idx) = max_sess_idx {
            let mut cur = self.sessions[s_idx].flow_head;
            while cur != NONE_FLOW {
                let b_idx = usize::from(cur);
                let b = &self.buckets[b_idx];
                if b.pkt_count > 0 && b.queued_bytes > max_bytes {
                    max_bytes = b.queued_bytes;
                    max_idx = Some(b_idx);
                }
                cur = b.next_in_session;
            }
        }
        if max_idx.is_none() {
            for (idx, b) in self.buckets.iter().enumerate() {
                if b.pkt_count > 0 && b.queued_bytes > max_bytes {
                    max_bytes = b.queued_bytes;
                    max_idx = Some(idx);
                }
            }
        }
        if let Some(b_idx) = max_idx {
            if let Some(slot_idx) = self.pop_bucket_head(b_idx) {
                self.free_slot(slot_idx);
                self.stats.codel_dropped += 1;
                return true;
            }
        }
        false
    }

    fn push_old_flow(&mut self, b_idx: usize) {
        self.buckets[b_idx].list_state = FlowListState::OldFlows;
        if !self.buckets[b_idx].in_old_ring && self.old_flows.push_back(b_idx as u16) {
            self.buckets[b_idx].in_old_ring = true;
        }
    }

    fn push_new_flow(&mut self, b_idx: usize) {
        self.buckets[b_idx].list_state = FlowListState::NewFlows;
        self.buckets[b_idx].deficit = QUANTUM_BYTES as i32;
        if !self.buckets[b_idx].in_new_ring && self.new_flows.push_back(b_idx as u16) {
            self.buckets[b_idx].in_new_ring = true;
        }
    }

    fn push_old_session(&mut self, s_idx: usize) {
        self.sessions[s_idx].list_state = FlowListState::OldFlows;
        if !self.sessions[s_idx].in_old_ring && self.old_sessions.push_back(s_idx as u16) {
            self.sessions[s_idx].in_old_ring = true;
        }
    }

    fn push_new_session(&mut self, s_idx: usize) {
        self.sessions[s_idx].list_state = FlowListState::NewFlows;
        self.sessions[s_idx].deficit = QUANTUM_BYTES as i32;
        if !self.sessions[s_idx].in_new_ring && self.new_sessions.push_back(s_idx as u16) {
            self.sessions[s_idx].in_new_ring = true;
        }
    }

    fn activate_danger(&mut self) {
        if self.danger_active {
            return;
        }
        self.danger_active = true;
        self.stats.danger_activations += 1;
        self.new_flows.clear();
        self.old_flows.clear();
        for b in self.buckets.iter_mut() {
            b.in_new_ring = false;
            b.in_old_ring = false;
            b.list_state = FlowListState::Idle;
            if b.pkt_count > 0 && b.session_deficit <= 0 {
                b.session_deficit = QUANTUM_BYTES as i32;
            }
        }
        self.new_sessions.clear();
        self.old_sessions.clear();
        for s_idx in 0..SESSION_BUCKETS {
            self.sessions[s_idx].in_new_ring = false;
            self.sessions[s_idx].in_old_ring = false;
            self.sessions[s_idx].list_state = FlowListState::Idle;
            if self.sessions[s_idx].pkt_count > 0 {
                if self.sessions[s_idx].queued_bytes > SPARSE_BACKLOG_LIMIT_BYTES {
                    self.sessions[s_idx].deficit = QUANTUM_BYTES as i32;
                    self.push_old_session(s_idx);
                } else {
                    self.push_new_session(s_idx);
                }
            } else {
                self.sessions[s_idx].deficit = 0;
            }
        }
    }

    fn deactivate_danger(&mut self) {
        if !self.danger_active {
            return;
        }
        self.danger_active = false;
        self.new_sessions.clear();
        self.old_sessions.clear();
        for s in self.sessions.iter_mut() {
            s.in_new_ring = false;
            s.in_old_ring = false;
            s.list_state = FlowListState::Idle;
            s.deficit = 0;
        }
        self.new_flows.clear();
        self.old_flows.clear();
        for b_idx in 0..FLOW_BUCKETS {
            self.buckets[b_idx].in_new_ring = false;
            self.buckets[b_idx].in_old_ring = false;
            self.buckets[b_idx].list_state = FlowListState::Idle;
            if self.buckets[b_idx].pkt_count > 0 {
                if self.buckets[b_idx].queued_bytes > SPARSE_BACKLOG_LIMIT_BYTES {
                    self.buckets[b_idx].deficit = QUANTUM_BYTES as i32;
                    self.push_old_flow(b_idx);
                } else {
                    self.push_new_flow(b_idx);
                }
            } else {
                self.buckets[b_idx].deficit = 0;
            }
        }
    }

    /// Enqueues an inner IPv4/IPv6 packet into its strict-FIFO 5-tuple bucket.
    pub fn enqueue(&mut self, ip_pkt: &[u8], now_us: u64) -> EnqueueOutcome {
        let (tuple, sparse_protected) = extract_flow_tuple(ip_pkt);
        let flow_hash = hash_flow_tuple(&tuple);
        let (_, session_id) = extract_session_key_from_tuple(&tuple, flow_hash);
        let b_idx = self.find_or_alloc_flow_bucket(session_id, flow_hash);

        if ip_pkt.is_empty() || ip_pkt.len() > self.max_queued_bytes {
            return EnqueueOutcome {
                accepted: false,
                flow_hash,
                bucket: b_idx as u16,
                sparse_flow: false,
                dropped_on_cap: 0,
            };
        }

        if self.is_high_occupancy() {
            self.activate_danger();
        }

        let mut dropped = 0u32;
        while self.queued_bytes + ip_pkt.len() > self.max_queued_bytes {
            if !self.drop_from_fattest_bucket() {
                break;
            }
            dropped += 1;
        }
        if self.queued_bytes + ip_pkt.len() > self.max_queued_bytes {
            return EnqueueOutcome {
                accepted: false,
                flow_hash,
                bucket: b_idx as u16,
                sparse_flow: false,
                dropped_on_cap: dropped,
            };
        }

        let slot_idx = match self.alloc_slot(ip_pkt, now_us, flow_hash, sparse_protected) {
            Some(idx) => idx,
            None => {
                if self.drop_from_fattest_bucket() {
                    dropped += 1;
                }
                match self.alloc_slot(ip_pkt, now_us, flow_hash, sparse_protected) {
                    Some(idx) => idx,
                    None => {
                        return EnqueueOutcome {
                            accepted: false,
                            flow_hash,
                            bucket: b_idx as u16,
                            sparse_flow: false,
                            dropped_on_cap: dropped,
                        };
                    }
                }
            }
        };

        let s_idx = self.find_or_alloc_session_bucket(session_id);
        let was_flow_empty = self.buckets[b_idx].pkt_count == 0;
        let tail = self.buckets[b_idx].tail;
        if tail == NONE_IDX {
            self.buckets[b_idx].head = slot_idx;
            self.buckets[b_idx].tail = slot_idx;
        } else {
            self.slots[tail as usize].next = slot_idx;
            self.buckets[b_idx].tail = slot_idx;
        }
        self.buckets[b_idx].pkt_count += 1;
        self.buckets[b_idx].queued_bytes += ip_pkt.len() as u32;
        self.buckets[b_idx].session_idx = s_idx as u16;
        self.sessions[s_idx].pkt_count += 1;
        self.sessions[s_idx].queued_bytes += ip_pkt.len() as u32;
        self.queued_packets += 1;
        self.queued_bytes += ip_pkt.len();
        self.stats.enqueued += 1;

        if was_flow_empty {
            if self.buckets[b_idx].session_deficit <= 0 {
                self.buckets[b_idx].session_deficit = QUANTUM_BYTES as i32;
            }
            if self.buckets[b_idx].queued_bytes <= SPARSE_BACKLOG_LIMIT_BYTES {
                self.link_flow_to_session_head(b_idx, s_idx);
            } else {
                self.link_flow_to_session_tail(b_idx, s_idx);
            }
        }

        let sparse_flow = was_flow_empty
            && self.buckets[b_idx].queued_bytes <= SPARSE_BACKLOG_LIMIT_BYTES;

        if !self.danger_active {
            if self.buckets[b_idx].list_state == FlowListState::Idle {
                if self.buckets[b_idx].queued_bytes > SPARSE_BACKLOG_LIMIT_BYTES {
                    if self.buckets[b_idx].deficit <= 0 {
                        self.buckets[b_idx].deficit = QUANTUM_BYTES as i32;
                    }
                    self.push_old_flow(b_idx);
                } else {
                    self.push_new_flow(b_idx);
                }
            } else if self.buckets[b_idx].list_state == FlowListState::NewFlows
                && self.buckets[b_idx].queued_bytes > SPARSE_BACKLOG_LIMIT_BYTES
            {
                self.push_old_flow(b_idx);
            }
        } else if self.sessions[s_idx].list_state == FlowListState::Idle {
            if self.sessions[s_idx].queued_bytes > SPARSE_BACKLOG_LIMIT_BYTES {
                if self.sessions[s_idx].deficit <= 0 {
                    self.sessions[s_idx].deficit = QUANTUM_BYTES as i32;
                }
                self.push_old_session(s_idx);
            } else {
                self.push_new_session(s_idx);
            }
        } else if self.sessions[s_idx].list_state == FlowListState::NewFlows
            && self.sessions[s_idx].queued_bytes > SPARSE_BACKLOG_LIMIT_BYTES
        {
            self.push_old_session(s_idx);
        }

        if self.is_high_occupancy() {
            self.activate_danger();
        }

        EnqueueOutcome {
            accepted: true,
            flow_hash,
            bucket: b_idx as u16,
            sparse_flow,
            dropped_on_cap: dropped,
        }
    }

    fn codel_eval(&mut self, b_idx: usize, head_idx: u32, now_us: u64) -> (bool, u64) {
        let enqueue_us = self.slots[head_idx as usize].enqueue_us;
        let sojourn_us = now_us.saturating_sub(enqueue_us);
        if sojourn_us > self.stats.max_sojourn_us {
            self.stats.max_sojourn_us = sojourn_us;
        }
        if sojourn_us < self.target_us {
            self.buckets[b_idx].codel.first_above_time_us = 0;
            self.buckets[b_idx].codel.dropping = false;
            return (false, sojourn_us);
        }
        let target = self.target_us;
        let interval = self.interval_us;
        let codel = &mut self.buckets[b_idx].codel;
        if codel.first_above_time_us == 0 {
            codel.first_above_time_us = enqueue_us.saturating_add(target).saturating_add(interval);
        }
        if now_us < codel.first_above_time_us {
            codel.dropping = false;
            return (false, sojourn_us);
        }
        if !codel.dropping {
            codel.dropping = true;
            let delta = codel.count.saturating_sub(codel.last_count);
            codel.count = if delta > 1 && now_us.saturating_sub(codel.drop_next_us) < interval * 16 {
                delta
            } else {
                1
            };
            codel.drop_next_us = now_us;
            codel.last_count = codel.count;
        }
        if now_us >= codel.drop_next_us {
            codel.count = codel.count.saturating_add(1);
            let step = interval / u64::from(int_sqrt_u32(codel.count));
            codel.drop_next_us = now_us.saturating_add(step.max(1));
            return (true, sojourn_us);
        }
        (false, sojourn_us)
    }

    fn next_active_bucket(&mut self) -> Option<(usize, bool)> {
        loop {
            if let Some(b) = self.new_flows.pop_front() {
                let b_idx = usize::from(b);
                self.buckets[b_idx].in_new_ring = false;
                if self.buckets[b_idx].list_state != FlowListState::NewFlows {
                    continue;
                }
                if self.buckets[b_idx].pkt_count == 0 {
                    self.push_old_flow(b_idx);
                    continue;
                }
                if self.buckets[b_idx].deficit <= 0 {
                    self.buckets[b_idx].deficit += QUANTUM_BYTES as i32;
                    self.push_old_flow(b_idx);
                    continue;
                }
                return Some((b_idx, true));
            }
            if let Some(b) = self.old_flows.pop_front() {
                let b_idx = usize::from(b);
                self.buckets[b_idx].in_old_ring = false;
                if self.buckets[b_idx].list_state != FlowListState::OldFlows {
                    continue;
                }
                if self.buckets[b_idx].pkt_count == 0 {
                    self.buckets[b_idx].list_state = FlowListState::Idle;
                    self.buckets[b_idx].deficit = 0;
                    self.buckets[b_idx].codel.first_above_time_us = 0;
                    self.buckets[b_idx].codel.dropping = false;
                    continue;
                }
                if self.buckets[b_idx].deficit <= 0 {
                    self.buckets[b_idx].deficit += QUANTUM_BYTES as i32;
                    self.push_old_flow(b_idx);
                    continue;
                }
                return Some((b_idx, false));
            }
            return None;
        }
    }

    fn pick_session_flow(&mut self, s_idx: usize) -> Option<usize> {
        loop {
            let b_u16 = self.sessions[s_idx].flow_head;
            if b_u16 == NONE_FLOW {
                return None;
            }
            let b_idx = usize::from(b_u16);
            if self.buckets[b_idx].pkt_count == 0 {
                self.unlink_flow_from_session(b_idx, s_idx);
                continue;
            }
            if self.buckets[b_idx].session_deficit <= 0 {
                self.buckets[b_idx].session_deficit += QUANTUM_BYTES as i32;
                self.unlink_flow_from_session(b_idx, s_idx);
                self.link_flow_to_session_tail(b_idx, s_idx);
                continue;
            }
            return Some(b_idx);
        }
    }

    fn next_active_session_bucket(&mut self) -> Option<(usize, usize, bool)> {
        loop {
            if let Some(s) = self.new_sessions.pop_front() {
                let s_idx = usize::from(s);
                self.sessions[s_idx].in_new_ring = false;
                if self.sessions[s_idx].list_state != FlowListState::NewFlows {
                    continue;
                }
                if self.sessions[s_idx].pkt_count == 0 {
                    self.push_old_session(s_idx);
                    continue;
                }
                if self.sessions[s_idx].deficit <= 0 {
                    self.sessions[s_idx].deficit += QUANTUM_BYTES as i32;
                    self.push_old_session(s_idx);
                    continue;
                }
                if let Some(b_idx) = self.pick_session_flow(s_idx) {
                    return Some((b_idx, s_idx, true));
                }
                self.sessions[s_idx].list_state = FlowListState::Idle;
                self.sessions[s_idx].deficit = 0;
                continue;
            }
            if let Some(s) = self.old_sessions.pop_front() {
                let s_idx = usize::from(s);
                self.sessions[s_idx].in_old_ring = false;
                if self.sessions[s_idx].list_state != FlowListState::OldFlows {
                    continue;
                }
                if self.sessions[s_idx].pkt_count == 0 {
                    self.sessions[s_idx].list_state = FlowListState::Idle;
                    self.sessions[s_idx].deficit = 0;
                    continue;
                }
                if self.sessions[s_idx].deficit <= 0 {
                    self.sessions[s_idx].deficit += QUANTUM_BYTES as i32;
                    self.push_old_session(s_idx);
                    continue;
                }
                if let Some(b_idx) = self.pick_session_flow(s_idx) {
                    return Some((b_idx, s_idx, false));
                }
                self.sessions[s_idx].list_state = FlowListState::Idle;
                self.sessions[s_idx].deficit = 0;
                continue;
            }
            return None;
        }
    }

    fn requeue_flow_mode(&mut self, b_idx: usize, from_new: bool, pkt_len: usize) {
        if pkt_len > 0 {
            self.buckets[b_idx].deficit -= pkt_len as i32;
        }
        if self.buckets[b_idx].pkt_count > 0 {
            if from_new {
                if pkt_len > 0 && self.buckets[b_idx].deficit <= 0 {
                    self.buckets[b_idx].deficit += QUANTUM_BYTES as i32;
                    self.push_old_flow(b_idx);
                } else if !self.buckets[b_idx].in_new_ring
                    && self.new_flows.push_back(b_idx as u16)
                {
                    self.buckets[b_idx].in_new_ring = true;
                }
            } else {
                self.push_old_flow(b_idx);
            }
        } else if from_new {
            self.push_old_flow(b_idx);
        } else {
            self.buckets[b_idx].list_state = FlowListState::Idle;
            self.buckets[b_idx].deficit = 0;
        }
    }

    fn requeue_session_mode(&mut self, b_idx: usize, s_idx: usize, from_new: bool, pkt_len: usize) {
        if pkt_len > 0 {
            self.buckets[b_idx].session_deficit -= pkt_len as i32;
            self.sessions[s_idx].deficit -= pkt_len as i32;
        }
        if self.buckets[b_idx].pkt_count > 0 {
            self.unlink_flow_from_session(b_idx, s_idx);
            self.link_flow_to_session_tail(b_idx, s_idx);
        }
        if self.sessions[s_idx].pkt_count > 0 {
            if from_new {
                if pkt_len > 0 && self.sessions[s_idx].deficit <= 0 {
                    self.sessions[s_idx].deficit += QUANTUM_BYTES as i32;
                    self.push_old_session(s_idx);
                } else if !self.sessions[s_idx].in_new_ring
                    && self.new_sessions.push_back(s_idx as u16)
                {
                    self.sessions[s_idx].in_new_ring = true;
                }
            } else {
                self.push_old_session(s_idx);
            }
        } else if from_new {
            self.push_old_session(s_idx);
        } else {
            self.sessions[s_idx].list_state = FlowListState::Idle;
            self.sessions[s_idx].deficit = 0;
        }
    }

    /// Dequeues the next fair-scheduled packet into `out` (reusing its capacity),
    /// applying CoDel sojourn ECN marking or head drop when congestion persists.
    pub fn dequeue_into(&mut self, now_us: u64, out: &mut Vec<u8>) -> Option<DequeueMeta> {
        loop {
            let used_danger = self.danger_active;
            let (b_idx, s_idx, from_new) = if used_danger {
                self.next_active_session_bucket()?
            } else {
                let (b_idx, from_new) = self.next_active_bucket()?;
                (b_idx, usize::from(self.buckets[b_idx].session_idx), from_new)
            };
            let head_idx = self.buckets[b_idx].head;
            if head_idx == NONE_IDX {
                continue;
            }
            let (codel_trigger, sojourn_us) = self.codel_eval(b_idx, head_idx, now_us);
            let should_activate = self.is_high_occupancy() || sojourn_us > self.target_us;
            let mut ecn_marked = false;
            if codel_trigger {
                let is_ecn = is_ip_ecn_capable(&self.slots[head_idx as usize].data);
                if is_ecn {
                    if try_mark_ip_ecn_ce(&mut self.slots[head_idx as usize].data) {
                        self.stats.codel_ecn_marked += 1;
                        ecn_marked = true;
                    }
                } else {
                    let protected = self.buckets[b_idx].pkt_count <= 1
                        && self.slots[head_idx as usize].sparse_protected;
                    if !protected {
                        if let Some(dropped_idx) = self.pop_bucket_head(b_idx) {
                            self.free_slot(dropped_idx);
                            self.stats.codel_dropped += 1;
                        }
                        if used_danger {
                            self.requeue_session_mode(b_idx, s_idx, from_new, 0);
                        } else {
                            self.requeue_flow_mode(b_idx, from_new, 0);
                        }
                        if should_activate {
                            self.activate_danger();
                        } else if self.danger_active
                            && self.is_low_occupancy()
                            && sojourn_us <= self.target_us
                        {
                            self.deactivate_danger();
                        }
                        continue;
                    }
                }
            }

            let slot_idx = self.pop_bucket_head(b_idx)?;
            let pkt_len = self.slots[slot_idx as usize].data.len();
            let flow_hash = self.slots[slot_idx as usize].flow_hash;
            out.clear();
            out.extend_from_slice(&self.slots[slot_idx as usize].data);
            self.free_slot(slot_idx);

            if used_danger {
                self.requeue_session_mode(b_idx, s_idx, from_new, pkt_len);
            } else {
                self.requeue_flow_mode(b_idx, from_new, pkt_len);
            }

            if should_activate {
                self.activate_danger();
            } else if self.danger_active
                && self.is_low_occupancy()
                && sojourn_us <= self.target_us
            {
                self.deactivate_danger();
            }

            self.stats.dequeued += 1;
            if from_new {
                self.stats.sparse_boosted += 1;
            }

            return Some(DequeueMeta {
                flow_hash,
                bucket: b_idx as u16,
                len: pkt_len,
                sojourn_us,
                sparse_boosted: from_new,
                ecn_marked,
            });
        }
    }
}
