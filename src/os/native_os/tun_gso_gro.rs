//! Pure safe zero-allocation Linux TUN `IFF_VNET_HDR` GSO segmentation & TCP GRO coalescing.
//!
//! - Uplink (`TUN -> VPN`): reads a single `<= 64 KiB` `VIRTIO_NET_HDR_GSO_TCPV4/6` super-packet
//!   in one `readv(2)` syscall and segments it in L1 cache into `<= 64` valid MSS-sized L3 packets.
//! - Downlink (`VPN -> TUN`): coalesces contiguous in-order IPv4 TCP segments from `recvmmsg(2)`
//!   into a single `VIRTIO_NET_HDR_GSO_TCPV4` super-packet delivered via one `writev(2)` syscall.

#![forbid(unsafe_code)]

use std::io;

pub const VIRTIO_NET_HDR_LEN: usize = 10;
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

pub const TUN_F_CSUM: usize = 0x01;
pub const TUN_F_TSO4: usize = 0x02;
pub const TUN_F_TSO6: usize = 0x04;
pub const TUN_F_TSO_ECN: usize = 0x08;

const IP_PROTO_TCP: u8 = 6;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_URG: u8 = 0x20;
const TCP_FLAG_ECE: u8 = 0x40;
const TCP_FLAG_CWR: u8 = 0x80;
const TCP_GRO_DISALLOWED_FLAGS: u8 =
    TCP_FLAG_FIN | TCP_FLAG_SYN | TCP_FLAG_RST | TCP_FLAG_URG | TCP_FLAG_CWR;

pub const GSO_RAW_BUF_LEN: usize = 65_536;
pub const GSO_MAX_SEG_BYTES: usize = 2_048;
pub const GSO_QUEUE_SLOTS: usize = 64;
const GRO_MAX_PKT_LEN: usize = 65_535;
const GRO_FLOW_SLOTS: usize = 8;

#[inline]
pub fn ones_sum(data: &[u8]) -> u64 {
    let mut sum: u64 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u64::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u64::from(last) << 8;
    }
    sum
}

#[inline]
pub fn fold16(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

#[inline]
fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = ones_sum(hdr);
    if hdr.len() >= 12 {
        sum = sum.wrapping_sub(u64::from(u16::from_be_bytes([hdr[10], hdr[11]])));
    }
    !fold16(sum)
}

#[inline]
fn tcp_checksum(src_dst: &[u8], tcp_seg: &[u8]) -> u16 {
    let mut sum = ones_sum(src_dst) + u64::from(IP_PROTO_TCP) + (tcp_seg.len() as u64);
    sum += ones_sum(tcp_seg);
    if tcp_seg.len() >= 18 {
        sum = sum.wrapping_sub(u64::from(u16::from_be_bytes([tcp_seg[16], tcp_seg[17]])));
    }
    !fold16(sum)
}

#[inline]
fn ipv4_pseudo_partial_zero_len(src_dst: &[u8]) -> u16 {
    fold16(ones_sum(src_dst) + u64::from(IP_PROTO_TCP))
}

/// Completes a `VIRTIO_NET_HDR_F_NEEDS_CSUM` partial transport checksum in-place.
pub fn complete_partial_checksum(pkt: &mut [u8], csum_start: u16, csum_offset: u16) -> io::Result<()> {
    let start = usize::from(csum_start);
    let field = start
        .checked_add(usize::from(csum_offset))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "virtio csum offset overflow"))?;
    let end = field
        .checked_add(2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "virtio csum end overflow"))?;
    if start >= pkt.len() || end > pkt.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "virtio partial checksum bounds out of range",
        ));
    }
    let final_csum = !fold16(ones_sum(&pkt[start..]));
    pkt[field..end].copy_from_slice(&final_csum.to_be_bytes());
    Ok(())
}

/// Pre-allocated uplink GSO segmentation queue (`0` per-packet heap allocations).
pub struct GsoRxQueue {
    pub raw_buf: Vec<u8>,
    slots: Vec<[u8; GSO_MAX_SEG_BYTES]>,
    lens: [u16; GSO_QUEUE_SLOTS],
    head: usize,
    tail: usize,
}

impl GsoRxQueue {
    pub fn new() -> Self {
        Self {
            raw_buf: vec![0u8; GSO_RAW_BUF_LEN],
            slots: vec![[0u8; GSO_MAX_SEG_BYTES]; GSO_QUEUE_SLOTS],
            lens: [0u16; GSO_QUEUE_SLOTS],
            head: 0,
            tail: 0,
        }
    }

    #[inline]
    pub fn has_pending(&self) -> bool {
        self.head < self.tail
    }

    #[inline]
    pub fn pop_into(&mut self, dst: &mut [u8]) -> Option<io::Result<usize>> {
        if self.head >= self.tail {
            return None;
        }
        let idx = self.head;
        let len = usize::from(self.lens[idx]);
        self.head += 1;
        if self.head == self.tail {
            self.head = 0;
            self.tail = 0;
        }
        if len > dst.len() {
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GSO segment exceeds caller buffer",
            )));
        }
        dst[..len].copy_from_slice(&self.slots[idx][..len]);
        Some(Ok(len))
    }

    /// Splits a `VIRTIO_NET_HDR_GSO_TCPV4` or `GSO_TCPV6` super-packet read into `raw_buf[..len]`
    /// into `N <= GSO_QUEUE_SLOTS` checksum-complete MSS segments queued in `self.slots`.
    pub fn segment_from_raw(
        &mut self,
        raw_len: usize,
        flags: u8,
        gso_type: u8,
        gso_size: u16,
        csum_start: u16,
        csum_offset: u16,
    ) -> io::Result<usize> {
        self.head = 0;
        self.tail = 0;
        if raw_len == 0 || raw_len > self.raw_buf.len() {
            return Ok(0);
        }
        let base_gso = gso_type & !VIRTIO_NET_HDR_GSO_ECN;
        if base_gso == VIRTIO_NET_HDR_GSO_NONE {
            if raw_len > GSO_MAX_SEG_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-GSO TUN packet exceeds slot capacity",
                ));
            }
            self.slots[0][..raw_len].copy_from_slice(&self.raw_buf[..raw_len]);
            if (flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
                complete_partial_checksum(&mut self.slots[0][..raw_len], csum_start, csum_offset)?;
            }
            self.lens[0] = raw_len as u16;
            self.tail = 1;
            return Ok(1);
        }

        let mss = usize::from(gso_size);
        if mss < 64 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid GSO MSS"));
        }

        match base_gso {
            VIRTIO_NET_HDR_GSO_TCPV4 => self.split_tcpv4(raw_len, mss),
            VIRTIO_NET_HDR_GSO_TCPV6 => self.split_tcpv6(raw_len, mss),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported virtio_net GSO type",
            )),
        }
    }

    fn split_tcpv4(&mut self, raw_len: usize, mss: usize) -> io::Result<usize> {
        if raw_len < 40 || (self.raw_buf[0] >> 4) != 4 || self.raw_buf[9] != IP_PROTO_TCP {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid GSO TCPv4 frame"));
        }
        let ihl = usize::from(self.raw_buf[0] & 0x0F) * 4;
        if ihl < 20 || raw_len < ihl + 20 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated GSO IPv4 header"));
        }
        let tcp_hl = usize::from(self.raw_buf[ihl + 12] >> 4) * 4;
        let hdr_len = ihl + tcp_hl;
        if tcp_hl < 20 || hdr_len > raw_len || hdr_len + mss > GSO_MAX_SEG_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid GSO TCPv4 header"));
        }
        let pay_total = raw_len - hdr_len;
        let base_id = u16::from_be_bytes([self.raw_buf[4], self.raw_buf[5]]);
        let base_seq = u32::from_be_bytes([
            self.raw_buf[ihl + 4],
            self.raw_buf[ihl + 5],
            self.raw_buf[ihl + 6],
            self.raw_buf[ihl + 7],
        ]);
        let orig_flags = self.raw_buf[ihl + 13];

        let mut off = 0usize;
        let mut count = 0usize;
        while off < pay_total || (pay_total == 0 && count == 0) {
            if count >= GSO_QUEUE_SLOTS {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "GSO segment count overflow"));
            }
            let seg_pay = (pay_total - off).min(mss);
            let is_first = count == 0;
            let is_last = off + seg_pay >= pay_total;
            let seg_tot = hdr_len + seg_pay;
            let slot = &mut self.slots[count][..seg_tot];

            slot[..hdr_len].copy_from_slice(&self.raw_buf[..hdr_len]);
            slot[hdr_len..seg_tot].copy_from_slice(&self.raw_buf[hdr_len + off..hdr_len + off + seg_pay]);

            slot[2..4].copy_from_slice(&(seg_tot as u16).to_be_bytes());
            slot[4..6].copy_from_slice(&base_id.wrapping_add(count as u16).to_be_bytes());
            slot[10..12].copy_from_slice(&[0, 0]);
            let ip_csum = ipv4_header_checksum(&slot[..ihl]);
            slot[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            let seg_seq = base_seq.wrapping_add(off as u32);
            slot[ihl + 4..ihl + 8].copy_from_slice(&seg_seq.to_be_bytes());
            let mut seg_flags = orig_flags;
            if !is_last {
                seg_flags &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
            }
            if !is_first {
                seg_flags &= !TCP_FLAG_CWR;
            }
            slot[ihl + 13] = seg_flags;
            slot[ihl + 16..ihl + 18].copy_from_slice(&[0, 0]);
            let mut src_dst = [0u8; 8];
            src_dst.copy_from_slice(&slot[12..20]);
            let tcp_csum = tcp_checksum(&src_dst, &slot[ihl..seg_tot]);
            slot[ihl + 16..ihl + 18].copy_from_slice(&tcp_csum.to_be_bytes());

            self.lens[count] = seg_tot as u16;
            count += 1;
            off += seg_pay;
            if pay_total == 0 {
                break;
            }
        }
        self.tail = count;
        Ok(count)
    }

    fn split_tcpv6(&mut self, raw_len: usize, mss: usize) -> io::Result<usize> {
        const IPV6_HLEN: usize = 40;
        if raw_len < IPV6_HLEN + 20 || (self.raw_buf[0] >> 4) != 6 || self.raw_buf[6] != IP_PROTO_TCP {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid GSO TCPv6 frame"));
        }
        let tcp_hl = usize::from(self.raw_buf[IPV6_HLEN + 12] >> 4) * 4;
        let hdr_len = IPV6_HLEN + tcp_hl;
        if tcp_hl < 20 || hdr_len > raw_len || hdr_len + mss > GSO_MAX_SEG_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid GSO TCPv6 header"));
        }
        let pay_total = raw_len - hdr_len;
        let base_seq = u32::from_be_bytes([
            self.raw_buf[IPV6_HLEN + 4],
            self.raw_buf[IPV6_HLEN + 5],
            self.raw_buf[IPV6_HLEN + 6],
            self.raw_buf[IPV6_HLEN + 7],
        ]);
        let orig_flags = self.raw_buf[IPV6_HLEN + 13];

        let mut off = 0usize;
        let mut count = 0usize;
        while off < pay_total || (pay_total == 0 && count == 0) {
            if count >= GSO_QUEUE_SLOTS {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "GSO v6 segment count overflow"));
            }
            let seg_pay = (pay_total - off).min(mss);
            let is_first = count == 0;
            let is_last = off + seg_pay >= pay_total;
            let seg_tot = hdr_len + seg_pay;
            let slot = &mut self.slots[count][..seg_tot];

            slot[..hdr_len].copy_from_slice(&self.raw_buf[..hdr_len]);
            slot[hdr_len..seg_tot].copy_from_slice(&self.raw_buf[hdr_len + off..hdr_len + off + seg_pay]);

            let v6_pay_len = (tcp_hl + seg_pay) as u16;
            slot[4..6].copy_from_slice(&v6_pay_len.to_be_bytes());
            let seg_seq = base_seq.wrapping_add(off as u32);
            slot[IPV6_HLEN + 4..IPV6_HLEN + 8].copy_from_slice(&seg_seq.to_be_bytes());
            let mut seg_flags = orig_flags;
            if !is_last {
                seg_flags &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
            }
            if !is_first {
                seg_flags &= !TCP_FLAG_CWR;
            }
            slot[IPV6_HLEN + 13] = seg_flags;
            slot[IPV6_HLEN + 16..IPV6_HLEN + 18].copy_from_slice(&[0, 0]);
            let mut src_dst = [0u8; 32];
            src_dst.copy_from_slice(&slot[8..40]);
            let tcp_csum = tcp_checksum(&src_dst, &slot[IPV6_HLEN..seg_tot]);
            slot[IPV6_HLEN + 16..IPV6_HLEN + 18].copy_from_slice(&tcp_csum.to_be_bytes());

            self.lens[count] = seg_tot as u16;
            count += 1;
            off += seg_pay;
            if pay_total == 0 {
                break;
            }
        }
        self.tail = count;
        Ok(count)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct GroFlowKey {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
}

struct GroFlowSlot {
    active: bool,
    key: GroFlowKey,
    ack: u32,
    win: u16,
    tos: u8,
    ttl: u8,
    df: bool,
    ece: bool,
    tcp_hl: u8,
    tcp_opts: [u8; 40],
    gso_size: u16,
    next_seq: u32,
    total_len: usize,
    seg_count: u16,
    buf: Vec<u8>,
}

impl GroFlowSlot {
    fn empty() -> Self {
        Self {
            active: false,
            key: GroFlowKey {
                src_ip: [0; 4],
                dst_ip: [0; 4],
                src_port: 0,
                dst_port: 0,
            },
            ack: 0,
            win: 0,
            tos: 0,
            ttl: 0,
            df: false,
            ece: false,
            tcp_hl: 20,
            tcp_opts: [0u8; 40],
            gso_size: 0,
            next_seq: 0,
            total_len: 0,
            seg_count: 0,
            buf: vec![0u8; GRO_MAX_PKT_LEN],
        }
    }

    fn finalize_and_emit<F>(&mut self, emit: &mut F) -> io::Result<()>
    where
        F: FnMut(&[u8; VIRTIO_NET_HDR_LEN], &[u8]) -> io::Result<usize>,
    {
        if !self.active || self.total_len == 0 {
            self.active = false;
            return Ok(());
        }
        let mut hdr = [0u8; VIRTIO_NET_HDR_LEN];
        if self.seg_count > 1 {
            let ihl = 20usize;
            let tcp_hl = usize::from(self.tcp_hl);
            let tot = self.total_len;
            self.buf[2..4].copy_from_slice(&(tot as u16).to_be_bytes());
            self.buf[10..12].copy_from_slice(&[0, 0]);
            let ip_csum = ipv4_header_checksum(&self.buf[..ihl]);
            self.buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            let mut src_dst = [0u8; 8];
            src_dst.copy_from_slice(&self.buf[12..20]);
            let psum = ipv4_pseudo_partial_zero_len(&src_dst);
            self.buf[ihl + 16..ihl + 18].copy_from_slice(&psum.to_be_bytes());

            hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
            hdr[2..4].copy_from_slice(&((ihl + tcp_hl) as u16).to_ne_bytes());
            hdr[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
            hdr[6..8].copy_from_slice(&(ihl as u16).to_ne_bytes());
            hdr[8..10].copy_from_slice(&16u16.to_ne_bytes());
        }
        let len = self.total_len;
        self.active = false;
        self.total_len = 0;
        self.seg_count = 0;
        let _ = emit(&hdr, &self.buf[..len])?;
        Ok(())
    }
}

/// Downlink IPv4 TCP GRO coalescer (`8` simultaneous flow slots, `0` per-packet allocations).
pub struct GroTxTable {
    slots: Vec<GroFlowSlot>,
    next_evict: usize,
}

impl GroTxTable {
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(GRO_FLOW_SLOTS);
        for _ in 0..GRO_FLOW_SLOTS {
            slots.push(GroFlowSlot::empty());
        }
        Self { slots, next_evict: 0 }
    }

    /// Coalesces a batch of decrypted L3 packets stored in a flat buffer + `(start, end)` ranges.
    pub fn coalesce_and_emit_ranges<F>(
        &mut self,
        buf: &[u8],
        ranges: &[(usize, usize)],
        mut emit: F,
    ) -> io::Result<usize>
    where
        F: FnMut(&[u8; VIRTIO_NET_HDR_LEN], &[u8]) -> io::Result<usize>,
    {
        let mut slices: [&[u8]; 64] = [&[]; 64];
        let mut total = 0usize;
        for chunk in ranges.chunks(64) {
            for (i, &(s, e)) in chunk.iter().enumerate() {
                slices[i] = &buf[s..e];
            }
            total += self.coalesce_and_emit(&slices[..chunk.len()], &mut emit)?;
        }
        Ok(total)
    }

    /// Coalesces a batch of decrypted L3 packets and emits zero or more GRO super-packets.
    pub fn coalesce_and_emit<F>(&mut self, pkts: &[&[u8]], mut emit: F) -> io::Result<usize>
    where
        F: FnMut(&[u8; VIRTIO_NET_HDR_LEN], &[u8]) -> io::Result<usize>,
    {
        let zero_hdr = [0u8; VIRTIO_NET_HDR_LEN];
        let mut written = 0usize;
        for &pkt in pkts {
            if let Some(parsed) = parse_gro_ipv4_tcp(pkt) {
                if let Some(idx) = self.find_flow(parsed.key) {
                    let s = &mut self.slots[idx];
                    let opts_len = usize::from(parsed.tcp_hl).saturating_sub(20);
                    let can_merge = s.next_seq == parsed.seq
                        && s.ack == parsed.ack
                        && s.win == parsed.win
                        && s.tos == parsed.tos
                        && s.ttl == parsed.ttl
                        && s.df == parsed.df
                        && s.ece == parsed.ece
                        && s.tcp_hl == parsed.tcp_hl
                        && s.tcp_opts[..opts_len] == parsed.opts[..opts_len]
                        && parsed.pay_len <= usize::from(s.gso_size)
                        && s.total_len + parsed.pay_len <= GRO_MAX_PKT_LEN;
                    if can_merge {
                        let start = s.total_len;
                        let end = start + parsed.pay_len;
                        s.buf[start..end].copy_from_slice(&pkt[parsed.hdr_len..parsed.tot_len]);
                        s.total_len = end;
                        s.next_seq = s.next_seq.wrapping_add(parsed.pay_len as u32);
                        s.seg_count = s.seg_count.saturating_add(1);
                        if parsed.psh {
                            s.buf[20 + 13] |= TCP_FLAG_PSH;
                        }
                        if parsed.psh
                            || parsed.pay_len < usize::from(s.gso_size)
                            || s.total_len + usize::from(s.gso_size) > GRO_MAX_PKT_LEN
                        {
                            s.finalize_and_emit(&mut emit)?;
                        }
                        written += 1;
                        continue;
                    }
                    s.finalize_and_emit(&mut emit)?;
                    if parsed.psh {
                        let _ = emit(&zero_hdr, pkt)?;
                        written += 1;
                        continue;
                    }
                    Self::load_slot(s, &parsed, pkt);
                    written += 1;
                    continue;
                }

                if parsed.psh {
                    let _ = emit(&zero_hdr, pkt)?;
                    written += 1;
                    continue;
                }

                let idx = self.alloc_slot(&mut emit)?;
                Self::load_slot(&mut self.slots[idx], &parsed, pkt);
                written += 1;
            } else {
                // Flush any matching TCP flow first (e.g. FIN/RST/ACK-only) to preserve strict ordering.
                if let Some(key) = extract_ipv4_tcp_key(pkt) {
                    if let Some(idx) = self.find_flow(key) {
                        self.slots[idx].finalize_and_emit(&mut emit)?;
                    }
                }
                let _ = emit(&zero_hdr, pkt)?;
                written += 1;
            }
        }
        for s in &mut self.slots {
            if s.active {
                s.finalize_and_emit(&mut emit)?;
            }
        }
        Ok(written)
    }

    fn find_flow(&self, key: GroFlowKey) -> Option<usize> {
        self.slots.iter().position(|s| s.active && s.key == key)
    }

    fn alloc_slot<F>(&mut self, emit: &mut F) -> io::Result<usize>
    where
        F: FnMut(&[u8; VIRTIO_NET_HDR_LEN], &[u8]) -> io::Result<usize>,
    {
        if let Some(idx) = self.slots.iter().position(|s| !s.active) {
            return Ok(idx);
        }
        let idx = self.next_evict % GRO_FLOW_SLOTS;
        self.next_evict = (idx + 1) % GRO_FLOW_SLOTS;
        self.slots[idx].finalize_and_emit(emit)?;
        Ok(idx)
    }

    fn load_slot(s: &mut GroFlowSlot, p: &ParsedGroTcp, pkt: &[u8]) {
        s.active = true;
        s.key = p.key;
        s.ack = p.ack;
        s.win = p.win;
        s.tos = p.tos;
        s.ttl = p.ttl;
        s.df = p.df;
        s.ece = p.ece;
        s.tcp_hl = p.tcp_hl;
        let opts_len = usize::from(p.tcp_hl).saturating_sub(20);
        s.tcp_opts[..opts_len].copy_from_slice(&p.opts[..opts_len]);
        s.gso_size = p.pay_len as u16;
        s.next_seq = p.seq.wrapping_add(p.pay_len as u32);
        s.total_len = p.tot_len;
        s.seg_count = 1;
        s.buf[..p.tot_len].copy_from_slice(&pkt[..p.tot_len]);
    }
}

struct ParsedGroTcp {
    key: GroFlowKey,
    seq: u32,
    ack: u32,
    win: u16,
    tos: u8,
    ttl: u8,
    df: bool,
    ece: bool,
    psh: bool,
    tcp_hl: u8,
    hdr_len: usize,
    tot_len: usize,
    pay_len: usize,
    opts: [u8; 40],
}

fn extract_ipv4_tcp_key(pkt: &[u8]) -> Option<GroFlowKey> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || (pkt[0] & 0x0F) != 5 || pkt[9] != IP_PROTO_TCP {
        return None;
    }
    Some(GroFlowKey {
        src_ip: [pkt[12], pkt[13], pkt[14], pkt[15]],
        dst_ip: [pkt[16], pkt[17], pkt[18], pkt[19]],
        src_port: u16::from_be_bytes([pkt[20], pkt[21]]),
        dst_port: u16::from_be_bytes([pkt[22], pkt[23]]),
    })
}

fn parse_gro_ipv4_tcp(pkt: &[u8]) -> Option<ParsedGroTcp> {
    let key = extract_ipv4_tcp_key(pkt)?;
    let tot_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if tot_len > pkt.len() || tot_len < 40 || tot_len > 1600 {
        return None;
    }
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if (frag & 0x3FFF) != 0 {
        return None;
    }
    let tcp_hl = (pkt[20 + 12] >> 4) * 4;
    if tcp_hl < 20 || usize::from(tcp_hl) > 60 {
        return None;
    }
    let hdr_len = 20 + usize::from(tcp_hl);
    if tot_len <= hdr_len {
        return None;
    }
    let flags = pkt[20 + 13];
    if (flags & TCP_GRO_DISALLOWED_FLAGS) != 0 {
        return None;
    }
    let mut opts = [0u8; 40];
    let opts_len = usize::from(tcp_hl) - 20;
    opts[..opts_len].copy_from_slice(&pkt[40..40 + opts_len]);
    Some(ParsedGroTcp {
        key,
        seq: u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]),
        ack: u32::from_be_bytes([pkt[28], pkt[29], pkt[30], pkt[31]]),
        win: u16::from_be_bytes([pkt[34], pkt[35]]),
        tos: pkt[1],
        ttl: pkt[8],
        df: (frag & 0x4000) != 0,
        ece: (flags & TCP_FLAG_ECE) != 0,
        psh: (flags & TCP_FLAG_PSH) != 0,
        tcp_hl,
        hdr_len,
        tot_len,
        pay_len: tot_len - hdr_len,
        opts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_tcp_pkt(seq: u32, id: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let tot = 40 + payload.len();
        let mut p = vec![0u8; tot];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(tot as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = IP_PROTO_TCP;
        p[12..16].copy_from_slice(&[10, 66, 0, 2]);
        p[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let ip_csum = ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        p[20..22].copy_from_slice(&44321u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&1000u32.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&64000u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        let mut sd = [0u8; 8];
        sd.copy_from_slice(&p[12..20]);
        let tcp_csum = tcp_checksum(&sd, &p[20..]);
        p[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        p
    }

    #[test]
    fn gso_tcpv4_splits_superpacket_with_exact_checksums_and_flags() {
        let mut q = GsoRxQueue::new();
        let pay: Vec<u8> = (0..3000u32).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
        let super_pkt = make_ipv4_tcp_pkt(50_000, 100, TCP_FLAG_CWR | TCP_FLAG_PSH | 0x10, &pay);
        q.raw_buf[..super_pkt.len()].copy_from_slice(&super_pkt);

        let n = q
            .segment_from_raw(
                super_pkt.len(),
                VIRTIO_NET_HDR_F_NEEDS_CSUM,
                VIRTIO_NET_HDR_GSO_TCPV4,
                1240,
                20,
                16,
            )
            .expect("split tcpv4");
        assert_eq!(n, 3);

        let mut segs = Vec::new();
        let mut scratch = [0u8; 2048];
        while let Some(r) = q.pop_into(&mut scratch) {
            let k = r.expect("pop");
            segs.push(scratch[..k].to_vec());
        }
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].len(), 40 + 1240);
        assert_eq!(segs[1].len(), 40 + 1240);
        assert_eq!(segs[2].len(), 40 + 520);
        // CWR only on first, PSH only on last (counterfactual flag distribution)
        assert_ne!(segs[0][33] & TCP_FLAG_CWR, 0);
        assert_eq!(segs[1][33] & TCP_FLAG_CWR, 0);
        assert_eq!(segs[0][33] & TCP_FLAG_PSH, 0);
        assert_ne!(segs[2][33] & TCP_FLAG_PSH, 0);
        assert_ne!(segs[0][4..6], segs[1][4..6]);
        for (idx, s) in segs.iter().enumerate() {
            assert_eq!(fold16(ones_sum(&s[..20])), 0xFFFF, "valid IPv4 csum seg {idx}");
            let tcp_verify = ones_sum(&s[12..20]) + u64::from(IP_PROTO_TCP) + ((s.len() - 20) as u64) + ones_sum(&s[20..]);
            assert_eq!(fold16(tcp_verify), 0xFFFF, "valid TCP csum seg {idx}");
        }
    }

    #[test]
    fn gro_coalesces_contiguous_segments_and_separates_out_of_order() {
        let mut gro = GroTxTable::new();
        let p1 = make_ipv4_tcp_pkt(10_000, 1, 0x10, &[0xAA; 1240]);
        let p2 = make_ipv4_tcp_pkt(11_240, 2, 0x10, &[0xBB; 1240]);
        let p3 = make_ipv4_tcp_pkt(12_480, 3, 0x10 | TCP_FLAG_PSH, &[0xCC; 500]);
        let mut emitted = Vec::new();
        gro.coalesce_and_emit(&[&p1, &p2, &p3], |hdr, data| {
            emitted.push((*hdr, data.to_vec()));
            Ok(data.len())
        })
        .expect("coalesce");
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].0[0], VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(emitted[0].0[1], VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(u16::from_ne_bytes([emitted[0].0[4], emitted[0].0[5]]), 1240);
        assert_eq!(emitted[0].1.len(), 40 + 1240 + 1240 + 500);
        assert_eq!(fold16(ones_sum(&emitted[0].1[..20])), 0xFFFF);

        // Counterfactual: non-contiguous seq must NOT merge
        let p_gap = make_ipv4_tcp_pkt(99_999, 4, 0x10, &[0xDD; 1240]);
        let mut emitted2 = Vec::new();
        gro.coalesce_and_emit(&[&p1, &p_gap], |hdr, data| {
            emitted2.push((*hdr, data.to_vec()));
            Ok(data.len())
        })
        .expect("no merge");
        assert_eq!(emitted2.len(), 2);
        assert_ne!(emitted.len(), emitted2.len());
    }
}
