//! Per-5-tuple strict-FIFO DRR++ + danger-gated hierarchical session DRR + CoDel AQM pacer.

use super::consts::{
    CODEL_INTERVAL_US, CODEL_TARGET_US, DEFAULT_MAX_QUEUED_BYTES, FLOW_BUCKETS, MAX_SLOTS,
    NONE_FLOW, NONE_IDX, PREALLOC_SLOTS, PROBE_LIMIT, QUANTUM_BYTES, SESSION_BUCKETS,
    SLOT_INIT_CAP, SPARSE_BACKLOG_LIMIT_BYTES,
};
use super::types::{
    extract_flow_tuple, extract_session_key_from_tuple, fmix32, hash_flow_tuple, int_sqrt_u32,
    is_ip_ecn_capable, try_mark_ip_ecn_ce, BucketState, CodelState, DequeueMeta, EnqueueOutcome,
    FlowListState, IndexRing, PacketSlot, QosPacerStats, SessionState,
};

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
