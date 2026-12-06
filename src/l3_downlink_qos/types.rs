//! Flow/session state types, IPv4/IPv6 5-tuple hashing, and RFC 1624 ECN helpers.

use super::consts::{NONE_FLOW, NONE_IDX};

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
pub(super) enum FlowListState {
    Idle,
    NewFlows,
    OldFlows,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct CodelState {
    pub(super) first_above_time_us: u64,
    pub(super) drop_next_us: u64,
    pub(super) count: u32,
    pub(super) last_count: u32,
    pub(super) dropping: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct BucketState {
    pub(super) head: u32,
    pub(super) tail: u32,
    pub(super) pkt_count: u32,
    pub(super) queued_bytes: u32,
    pub(super) deficit: i32,
    pub(super) session_deficit: i32,
    pub(super) flow_hash: u32,
    pub(super) session_id: u64,
    pub(super) session_idx: u16,
    pub(super) prev_in_session: u16,
    pub(super) next_in_session: u16,
    pub(super) list_state: FlowListState,
    pub(super) in_new_ring: bool,
    pub(super) in_old_ring: bool,
    pub(super) in_session_queue: bool,
    pub(super) codel: CodelState,
}

impl BucketState {
    pub(super) const fn empty() -> Self {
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
pub(super) struct SessionState {
    pub(super) session_id: u64,
    pub(super) pkt_count: u32,
    pub(super) queued_bytes: u32,
    pub(super) deficit: i32,
    pub(super) list_state: FlowListState,
    pub(super) in_new_ring: bool,
    pub(super) in_old_ring: bool,
    pub(super) flow_head: u16,
    pub(super) flow_tail: u16,
}

impl SessionState {
    pub(super) const fn empty() -> Self {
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
pub(super) struct PacketSlot {
    pub(super) data: Vec<u8>,
    pub(super) enqueue_us: u64,
    pub(super) next: u32,
    pub(super) flow_hash: u32,
    pub(super) sparse_protected: bool,
}

#[derive(Debug, Clone)]
pub(super) struct IndexRing {
    buf: Vec<u16>,
    head: usize,
    tail: usize,
    len: usize,
    cap: usize,
}

impl IndexRing {
    pub(super) fn new(cap: usize) -> Self {
        debug_assert!(cap.is_power_of_two() && cap > 0);
        Self {
            buf: vec![0u16; cap],
            head: 0,
            tail: 0,
            len: 0,
            cap,
        }
    }

    pub(super) fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    pub(super) fn push_back(&mut self, val: u16) -> bool {
        if self.len >= self.cap {
            return false;
        }
        self.buf[self.tail] = val;
        self.tail = (self.tail + 1) & (self.cap - 1);
        self.len += 1;
        true
    }

    pub(super) fn pop_front(&mut self) -> Option<u16> {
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
pub(super) fn fmix32(mut h: u32) -> u32 {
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

pub(super) fn extract_session_key_from_tuple(t: &FlowTuple, flow_hash: u32) -> (u32, u64) {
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

pub(super) fn hash_flow_tuple(t: &FlowTuple) -> u32 {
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

pub(super) fn is_ip_ecn_capable(pkt: &[u8]) -> bool {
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

pub(super) fn int_sqrt_u32(n: u32) -> u32 {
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
