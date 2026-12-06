#![forbid(unsafe_code)]

//! Shannon delay-gated adaptive `GF(2^8)` erasure FEC controller for `BVPN0001`.
//!
//! Composes directly with `crate::fec_turbo` (`encode_block_into`, `FecTurboDecoder`)
//! and `crate::wire_packet::FLAG_FEC_SHARD` (`0x04`):
//! - Clean fiber (`loss_ppm <= 3_000`) or link-down (`loss_ppm > 250_000`) or
//!   delay-inflated congestion (`ewma_rtt_us - min_rtt_us >= 12_000`): instant
//!   zero-hysteresis shutoff (`parity_shards = 0`), emitting `0` FEC frames and
//!   passing raw IP packets untouched.
//! - Uncorrelated wireless erasure (`loss_ppm > 3_000` and `rtt_inflation_us < 12_000`):
//!   caps parity strictly at `<= 25%` (`k = 8, m = 1` for `0.3%..=2%`, `k = 8, m = 2`
//!   for `> 2%..=25%`) and reconstructs 1 or 2 erased packets per block without
//!   reordering already-delivered packets.
//!
//! 100% `wasm32-unknown-unknown` compatible (`#![forbid(unsafe_code)]`, zero
//! `std::net` or `std::time` dependencies).

use crate::fec_turbo::{
    encode_block_into, FecTurboDecoder, MAX_DATA_SHARDS, MAX_PARITY_SHARDS,
};
use crate::wire_packet::{FLAG_FEC_SHARD, MAX_WIRE_PAYLOAD};
use crate::VpnError;

/// Compact 12-byte big-endian FEC subheader carried inside `BVPN0001` when `FLAG_FEC_SHARD` is set.
pub const FEC_FRAME_HEADER_LEN: usize = 12;

/// Default systematic data shards per L3 erasure block (`k = 8`).
pub const FEC_DEFAULT_DATA_SHARDS: u8 = 8;

/// Strict maximum parity shards for `k = 8` (`m <= 2`, capping overhead at `<= 25%`).
pub const FEC_MAX_PARITY_SHARDS: u8 = 2;

/// Minimum observed loss (`0.3%` = `3_000 ppm`) required to activate parity.
pub const FEC_LOSS_ACTIVATION_PPM: u32 = 3_000;

/// Loss boundary (`2.0%` = `20_000 ppm`) separating `m = 1` (`12.5%`) from `m = 2` (`25%`).
pub const FEC_LOSS_TIER2_PPM: u32 = 20_000;

/// Link-down cutoff (`25.0%` = `250_000 ppm`) above which parity shuts off (`m = 0`).
pub const FEC_LOSS_LINK_DOWN_PPM: u32 = 250_000;

/// Maximum EWMA RTT inflation over `min_rtt_us` (`12 ms` = `12_000 us`) allowed for FEC.
/// Inflation `>= 12_000 us` proves router queue buildup (`dp/dR > 0`), triggering `m = 0`.
pub const FEC_CONGESTION_RTT_INFLATION_US: u64 = 12_000;

/// Rolling packet-sequence window size for `LinkErasureEstimator`.
pub const FEC_ESTIMATOR_WINDOW: usize = 256;

/// Rolling RTT window size for windowed `min_rtt_us`.
const RTT_MIN_WINDOW: usize = 32;

/// Bounded ring capacity of active FEC blocks on `L3ErasureFecReceiver`.
pub const FEC_RX_RING_CAP: usize = 8;

/// Bounded ring capacity of recently completed/retired block IDs.
const FEC_RETIRED_CAP: usize = 16;

/// Maximum inner IP packet length that fits inside `BVPN0001` with `FecFrameHeader` + 2B length tag.
pub const MAX_FEC_DATA_PAYLOAD: usize = MAX_WIRE_PAYLOAD - FEC_FRAME_HEADER_LEN - 2;

/// Shannon Channel Separation (`S*1`) adaptive FEC rate controller.
///
/// Activates parity ONLY on uncorrelated wireless erasures (`min_rtt_us > 0`,
/// `loss_ppm > 3_000`, AND `ewma_rtt_us.saturating_sub(min_rtt_us) < 12_000`),
/// capping strictly at `m = 1` (`12.5%`) for `0.3%..=2%` and `m = 2` (`25%`) for
/// `> 2%..=25%`. Enforces instant zero-hysteresis shutoff (`0`) when `min_rtt_us == 0`,
/// on congestion (`>= 12_000 us` RTT inflation), clean fiber (`<= 3_000 ppm`), or
/// link-down (`> 250_000 ppm`).
pub fn fec_rate_controller(loss_ppm: u32, min_rtt_us: u64, ewma_rtt_us: u64) -> u8 {
    let rtt_inflation_us = ewma_rtt_us.saturating_sub(min_rtt_us);
    if min_rtt_us == 0
        || rtt_inflation_us >= FEC_CONGESTION_RTT_INFLATION_US
        || loss_ppm > FEC_LOSS_LINK_DOWN_PPM
        || loss_ppm <= FEC_LOSS_ACTIVATION_PPM
    {
        return 0;
    }
    if loss_ppm <= FEC_LOSS_TIER2_PPM {
        1
    } else {
        FEC_MAX_PARITY_SHARDS
    }
}

/// Compact 12-byte FEC shard header carried inside `BVPN0001` payload when `FLAG_FEC_SHARD` is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecFrameHeader {
    pub block_id: u32,
    pub shard_idx: u8,
    pub data_shards: u8,
    pub parity_shards: u8,
    pub reserved: u8,
    pub orig_len: u16,
    pub block_max_len: u16,
}

impl FecFrameHeader {
    /// Serializes the 12-byte header in big-endian network byte order.
    pub fn encode(&self) -> [u8; FEC_FRAME_HEADER_LEN] {
        let blk = self.block_id.to_be_bytes();
        let orig = self.orig_len.to_be_bytes();
        let bmax = self.block_max_len.to_be_bytes();
        [
            blk[0],
            blk[1],
            blk[2],
            blk[3],
            self.shard_idx,
            self.data_shards,
            self.parity_shards,
            self.reserved,
            orig[0],
            orig[1],
            bmax[0],
            bmax[1],
        ]
    }

    /// Parses a 12-byte big-endian header from `bytes` without panicking.
    pub fn decode(bytes: &[u8]) -> Result<Self, VpnError> {
        if bytes.len() < FEC_FRAME_HEADER_LEN {
            return Err(VpnError::InvalidLength);
        }
        let b0 = *bytes.first().ok_or(VpnError::InvalidLength)?;
        let b1 = *bytes.get(1).ok_or(VpnError::InvalidLength)?;
        let b2 = *bytes.get(2).ok_or(VpnError::InvalidLength)?;
        let b3 = *bytes.get(3).ok_or(VpnError::InvalidLength)?;
        let shard_idx = *bytes.get(4).ok_or(VpnError::InvalidLength)?;
        let data_shards = *bytes.get(5).ok_or(VpnError::InvalidLength)?;
        let parity_shards = *bytes.get(6).ok_or(VpnError::InvalidLength)?;
        let reserved = *bytes.get(7).ok_or(VpnError::InvalidLength)?;
        let o0 = *bytes.get(8).ok_or(VpnError::InvalidLength)?;
        let o1 = *bytes.get(9).ok_or(VpnError::InvalidLength)?;
        let m0 = *bytes.get(10).ok_or(VpnError::InvalidLength)?;
        let m1 = *bytes.get(11).ok_or(VpnError::InvalidLength)?;
        Ok(Self {
            block_id: u32::from_be_bytes([b0, b1, b2, b3]),
            shard_idx,
            data_shards,
            parity_shards,
            reserved,
            orig_len: u16::from_be_bytes([o0, o1]),
            block_max_len: u16::from_be_bytes([m0, m1]),
        })
    }
}

fn validate_fec_header(hdr: FecFrameHeader) -> Result<usize, VpnError> {
    let k = usize::from(hdr.data_shards);
    let m = usize::from(hdr.parity_shards);
    let idx = usize::from(hdr.shard_idx);
    if k == 0 || k > MAX_DATA_SHARDS || m > MAX_PARITY_SHARDS || idx >= k + m {
        return Err(VpnError::InvalidInput);
    }
    let bmax = usize::from(hdr.block_max_len);
    let orig = usize::from(hdr.orig_len);
    if bmax == 0 || bmax > MAX_WIRE_PAYLOAD - FEC_FRAME_HEADER_LEN || orig > bmax {
        return Err(VpnError::InvalidLength);
    }
    if idx < k {
        if orig == 0 {
            return Err(VpnError::InvalidLength);
        }
        Ok(orig)
    } else {
        Ok(bmax)
    }
}

/// Encodes a 12-byte `FecFrameHeader` plus shard payload into `out` (reusing buffer capacity).
pub fn encode_fec_shard_frame(
    hdr: FecFrameHeader,
    shard: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), VpnError> {
    let expected_len = validate_fec_header(hdr)?;
    if shard.len() != expected_len {
        return Err(VpnError::InvalidLength);
    }
    out.clear();
    out.reserve(FEC_FRAME_HEADER_LEN + shard.len());
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(shard);
    Ok(())
}

/// Decodes and structurally validates a `FecFrameHeader` and its shard payload slice.
pub fn decode_fec_shard_frame(frame: &[u8]) -> Result<(FecFrameHeader, &[u8]), VpnError> {
    let hdr = FecFrameHeader::decode(frame)?;
    let expected_len = validate_fec_header(hdr)?;
    let payload = frame
        .get(FEC_FRAME_HEADER_LEN..)
        .ok_or(VpnError::InvalidLength)?;
    if payload.len() != expected_len {
        return Err(VpnError::InvalidLength);
    }
    Ok((hdr, payload))
}

/// Rolling 256-packet sequence-gap + windowed min-RTT / EWMA RTT link estimator.
#[derive(Debug, Clone)]
pub struct LinkErasureEstimator {
    initialized_seq: bool,
    first_seq: u64,
    highest_seq: u64,
    bitmap: [u64; 4],
    rtt_ring: [u64; RTT_MIN_WINDOW],
    rtt_ring_len: usize,
    rtt_ring_cursor: usize,
    ewma_rtt_us: u64,
    has_rtt: bool,
}

impl Default for LinkErasureEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkErasureEstimator {
    /// Creates a fresh link estimator with empty sequence and RTT windows.
    pub fn new() -> Self {
        Self {
            initialized_seq: false,
            first_seq: 0,
            highest_seq: 0,
            bitmap: [0u64; 4],
            rtt_ring: [0u64; RTT_MIN_WINDOW],
            rtt_ring_len: 0,
            rtt_ring_cursor: 0,
            ewma_rtt_us: 0,
            has_rtt: false,
        }
    }

    /// Records an arriving `BVPN0001` packet sequence counter into the 256-packet window.
    pub fn on_rx_seq(&mut self, seq: u64) {
        if !self.initialized_seq {
            self.initialized_seq = true;
            self.first_seq = seq;
            self.highest_seq = seq;
            self.bitmap = [1u64, 0, 0, 0];
            return;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= FEC_ESTIMATOR_WINDOW as u64 {
                self.bitmap = [1u64, 0, 0, 0];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                let mut dst = 3usize;
                loop {
                    if dst < word_shift {
                        if let Some(slot) = self.bitmap.get_mut(dst) {
                            *slot = 0;
                        }
                    } else {
                        let src = dst - word_shift;
                        let mut val = self.bitmap.get(src).copied().unwrap_or(0) << bit_shift;
                        if bit_shift != 0 && src > 0 {
                            val |= self.bitmap.get(src - 1).copied().unwrap_or(0)
                                >> (64 - bit_shift);
                        }
                        if let Some(slot) = self.bitmap.get_mut(dst) {
                            *slot = val;
                        }
                    }
                    if dst == 0 {
                        break;
                    }
                    dst -= 1;
                }
                self.bitmap[0] |= 1;
            }
            self.highest_seq = seq;
            return;
        }
        if seq < self.first_seq {
            return;
        }
        let delta = self.highest_seq - seq;
        if delta < FEC_ESTIMATOR_WINDOW as u64 {
            let word = (delta / 64) as usize;
            let bit = 1u64 << ((delta % 64) as u32);
            if let Some(slot) = self.bitmap.get_mut(word) {
                *slot |= bit;
            }
        }
    }

    /// Records a measured RTT sample in microseconds into the windowed min + EWMA filter.
    pub fn on_rtt_sample(&mut self, rtt_us: u64) {
        if rtt_us == 0 {
            return;
        }
        if let Some(slot) = self.rtt_ring.get_mut(self.rtt_ring_cursor) {
            *slot = rtt_us;
        }
        self.rtt_ring_cursor = (self.rtt_ring_cursor + 1) % RTT_MIN_WINDOW;
        if self.rtt_ring_len < RTT_MIN_WINDOW {
            self.rtt_ring_len += 1;
        }
        if !self.has_rtt {
            self.ewma_rtt_us = rtt_us;
            self.has_rtt = true;
        } else {
            self.ewma_rtt_us = (self.ewma_rtt_us.saturating_mul(7).saturating_add(rtt_us)) / 8;
        }
    }

    /// Convenience helper updating sequence window and optional RTT sample together.
    pub fn observe_packet(&mut self, seq: u64, rtt_us: Option<u64>) {
        self.on_rx_seq(seq);
        if let Some(rtt) = rtt_us {
            self.on_rtt_sample(rtt);
        }
    }

    /// Current rolling loss rate in parts-per-million (`0..=1_000_000`).
    pub fn loss_ppm(&self) -> u32 {
        if !self.initialized_seq {
            return 0;
        }
        let raw_span = self.highest_seq.saturating_sub(self.first_seq).saturating_add(1);
        let span = if raw_span > FEC_ESTIMATOR_WINDOW as u64 {
            FEC_ESTIMATOR_WINDOW as u64
        } else {
            raw_span
        };
        if span < 2 {
            return 0;
        }
        let mut received = 0u64;
        let mut idx = 0usize;
        while idx < 4 {
            let word_base = (idx as u64) * 64;
            if word_base < span {
                let rem = span - word_base;
                let masked = if rem >= 64 {
                    self.bitmap[idx]
                } else {
                    self.bitmap[idx] & ((1u64 << rem) - 1)
                };
                received = received.saturating_add(u64::from(masked.count_ones()));
            }
            idx += 1;
        }
        let lost = span.saturating_sub(received);
        let ppm = lost.saturating_mul(1_000_000) / span;
        if ppm > 1_000_000 {
            1_000_000
        } else {
            ppm as u32
        }
    }

    /// Windowed minimum RTT in microseconds (`0` if no samples recorded yet).
    pub fn min_rtt_us(&self) -> u64 {
        if self.rtt_ring_len == 0 {
            return 0;
        }
        let mut min_val = u64::MAX;
        let mut idx = 0usize;
        while idx < self.rtt_ring_len {
            if let Some(&val) = self.rtt_ring.get(idx) {
                if val < min_val {
                    min_val = val;
                }
            }
            idx += 1;
        }
        if min_val == u64::MAX {
            0
        } else {
            min_val
        }
    }

    /// Exponentially weighted moving average RTT in microseconds.
    pub fn ewma_rtt_us(&self) -> u64 {
        self.ewma_rtt_us
    }

    /// Current RTT inflation above `min_rtt_us` in microseconds.
    pub fn rtt_inflation_us(&self) -> u64 {
        self.ewma_rtt_us.saturating_sub(self.min_rtt_us())
    }

    /// Emits `(loss_ppm, rtt_inflation_us, parity_shards)` from the current rolling windows.
    pub fn estimate(&self) -> (u32, u64, u8) {
        let loss = self.loss_ppm();
        let min_rtt = self.min_rtt_us();
        let ewma_rtt = self.ewma_rtt_us();
        let inflation = ewma_rtt.saturating_sub(min_rtt);
        let parity = fec_rate_controller(loss, min_rtt, ewma_rtt);
        (loss, inflation, parity)
    }
}

/// Live erasure FEC telemetry counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FecLiveStats {
    pub data_sent: u64,
    pub parity_sent: u64,
    pub packets_recovered: u64,
    pub unrecoverable_blocks: u64,
    pub congestion_suppressions: u64,
}

/// Encoded outbound payload with the `BVPN0001` wire flag byte (`0` or `FLAG_FEC_SHARD`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FecOutboundFrame {
    pub flags: u8,
    pub payload: Vec<u8>,
}

/// Delay-gated streaming systematic L3 erasure FEC sender.
///
/// Zero buffering latency: each data packet is emitted immediately, and parity
/// shards (`m in 1..=2` per `k = 8` block) are appended at block completion.
/// Clean fiber (`m == 0`) or delay-inflated congestion emits raw passthrough
/// (`flags = 0`) with zero FEC overhead.
#[derive(Debug, Clone)]
pub struct L3ErasureFecSender {
    data_shards: u8,
    next_block_id: u32,
    in_block: usize,
    active_parity: u8,
    block_max_pkt_len: usize,
    block_pkts: Vec<Vec<u8>>,
    scratch_data: Vec<Vec<u8>>,
    scratch_parity: Vec<Vec<u8>>,
    stats: FecLiveStats,
}

impl Default for L3ErasureFecSender {
    fn default() -> Self {
        Self::new()
    }
}

impl L3ErasureFecSender {
    /// Creates a sender with default `k = 8` data shards per block.
    pub fn new() -> Self {
        Self::with_data_shards(FEC_DEFAULT_DATA_SHARDS)
    }

    /// Creates a sender with custom `data_shards` (`1..=MAX_DATA_SHARDS`, clamped cleanly).
    pub fn with_data_shards(data_shards: u8) -> Self {
        let k = if data_shards == 0 {
            1
        } else if usize::from(data_shards) > MAX_DATA_SHARDS {
            MAX_DATA_SHARDS as u8
        } else {
            data_shards
        };
        let k_usize = usize::from(k);
        Self {
            data_shards: k,
            next_block_id: 1,
            in_block: 0,
            active_parity: 0,
            block_max_pkt_len: 0,
            block_pkts: vec![Vec::new(); k_usize],
            scratch_data: vec![Vec::new(); k_usize],
            scratch_parity: vec![Vec::new(); usize::from(FEC_MAX_PARITY_SHARDS)],
            stats: FecLiveStats::default(),
        }
    }

    /// Returns live sender counters.
    pub fn stats(&self) -> FecLiveStats {
        self.stats
    }

    /// Returns configured `data_shards` (`k`).
    pub fn data_shards(&self) -> u8 {
        self.data_shards
    }

    /// Processes one outbound inner IP packet and pushes resulting `BVPN0001` payloads into `out`.
    ///
    /// Returns the active `parity_shards` (`0`, `1`, or `2`).
    pub fn push_packet(
        &mut self,
        pkt: &[u8],
        loss_ppm: u32,
        min_rtt_us: u64,
        ewma_rtt_us: u64,
        out: &mut Vec<FecOutboundFrame>,
    ) -> Result<u8, VpnError> {
        out.clear();
        if pkt.is_empty() || pkt.len() > MAX_FEC_DATA_PAYLOAD {
            return Err(VpnError::InvalidLength);
        }

        let requested_m = fec_rate_controller(loss_ppm, min_rtt_us, ewma_rtt_us);
        let inflation = ewma_rtt_us.saturating_sub(min_rtt_us);
        if loss_ppm > FEC_LOSS_ACTIVATION_PPM
            && loss_ppm <= FEC_LOSS_LINK_DOWN_PPM
            && inflation >= FEC_CONGESTION_RTT_INFLATION_US
        {
            self.stats.congestion_suppressions =
                self.stats.congestion_suppressions.saturating_add(1);
        }

        // Instant zero-hysteresis shutoff on clean fiber or congestion.
        if requested_m == 0 {
            if self.in_block > 0 {
                self.in_block = 0;
                self.active_parity = 0;
                self.block_max_pkt_len = 0;
                self.next_block_id = self.next_block_id.wrapping_add(1);
            }
            self.stats.data_sent = self.stats.data_sent.saturating_add(1);
            out.push(FecOutboundFrame {
                flags: 0,
                payload: pkt.to_vec(),
            });
            return Ok(0);
        }

        if self.in_block == 0 {
            self.active_parity = requested_m;
            self.block_max_pkt_len = 0;
        }
        let m = self.active_parity;
        let k = usize::from(self.data_shards);
        let shard_idx = self.in_block;

        if let Some(slot) = self.block_pkts.get_mut(shard_idx) {
            slot.clear();
            slot.extend_from_slice(pkt);
        }
        if pkt.len() > self.block_max_pkt_len {
            self.block_max_pkt_len = pkt.len();
        }

        let data_hdr = FecFrameHeader {
            block_id: self.next_block_id,
            shard_idx: shard_idx as u8,
            data_shards: self.data_shards,
            parity_shards: m,
            reserved: 0,
            orig_len: pkt.len() as u16,
            block_max_len: (2 + self.block_max_pkt_len) as u16,
        };
        let mut data_payload = Vec::with_capacity(FEC_FRAME_HEADER_LEN + pkt.len());
        encode_fec_shard_frame(data_hdr, pkt, &mut data_payload)?;
        out.push(FecOutboundFrame {
            flags: FLAG_FEC_SHARD,
            payload: data_payload,
        });
        self.stats.data_sent = self.stats.data_sent.saturating_add(1);
        self.in_block += 1;

        if self.in_block == k {
            self.emit_block_parity(m, out)?;
            self.in_block = 0;
            self.active_parity = 0;
            self.block_max_pkt_len = 0;
            self.next_block_id = self.next_block_id.wrapping_add(1);
        }
        Ok(m)
    }

    fn emit_block_parity(
        &mut self,
        m: u8,
        out: &mut Vec<FecOutboundFrame>,
    ) -> Result<(), VpnError> {
        let k = usize::from(self.data_shards);
        let m_usize = usize::from(m);
        let stride = 2 + self.block_max_pkt_len;

        let mut di = 0usize;
        while di < k {
            let pkt = self.block_pkts.get(di).ok_or(VpnError::InvalidInput)?;
            let buf = self.scratch_data.get_mut(di).ok_or(VpnError::InvalidInput)?;
            buf.clear();
            buf.resize(stride, 0);
            let len_be = (pkt.len() as u16).to_be_bytes();
            if let Some(dst) = buf.get_mut(0..2) {
                dst.copy_from_slice(&len_be);
            }
            if let Some(dst) = buf.get_mut(2..2 + pkt.len()) {
                dst.copy_from_slice(pkt);
            }
            di += 1;
        }

        let mut pi = 0usize;
        while pi < m_usize {
            let pbuf = self
                .scratch_parity
                .get_mut(pi)
                .ok_or(VpnError::InvalidInput)?;
            pbuf.clear();
            pbuf.resize(stride, 0);
            pi += 1;
        }

        {
            let mut data_refs: [&[u8]; MAX_DATA_SHARDS] = [&[]; MAX_DATA_SHARDS];
            let mut idx = 0usize;
            while idx < k {
                if let Some(buf) = self.scratch_data.get(idx) {
                    if let Some(slot) = data_refs.get_mut(idx) {
                        *slot = buf.as_slice();
                    }
                }
                idx += 1;
            }
            let mut parity_refs: [&mut [u8]; MAX_PARITY_SHARDS] = Default::default();
            for (p_idx, p_vec) in self.scratch_parity.iter_mut().take(m_usize).enumerate() {
                if let Some(slot) = parity_refs.get_mut(p_idx) {
                    *slot = p_vec.as_mut_slice();
                }
            }
            encode_block_into(&data_refs[..k], &mut parity_refs[..m_usize])?;
        }

        let mut p_idx = 0usize;
        while p_idx < m_usize {
            let parity_bytes = self
                .scratch_parity
                .get(p_idx)
                .ok_or(VpnError::InvalidInput)?;
            let hdr = FecFrameHeader {
                block_id: self.next_block_id,
                shard_idx: (k + p_idx) as u8,
                data_shards: self.data_shards,
                parity_shards: m,
                reserved: 0,
                orig_len: stride as u16,
                block_max_len: stride as u16,
            };
            let mut frame_buf = Vec::with_capacity(FEC_FRAME_HEADER_LEN + stride);
            encode_fec_shard_frame(hdr, parity_bytes, &mut frame_buf)?;
            out.push(FecOutboundFrame {
                flags: FLAG_FEC_SHARD,
                payload: frame_buf,
            });
            self.stats.parity_sent = self.stats.parity_sent.saturating_add(1);
            p_idx += 1;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct RxFecBlock {
    block_id: u32,
    order_seq: u64,
    data_shards: u8,
    parity_shards: u8,
    parity_stride: Option<usize>,
    present: [bool; MAX_DATA_SHARDS + MAX_PARITY_SHARDS],
    delivered: [bool; MAX_DATA_SHARDS],
    shards: [Vec<u8>; MAX_DATA_SHARDS + MAX_PARITY_SHARDS],
}

impl RxFecBlock {
    fn new(block_id: u32, order_seq: u64, data_shards: u8, parity_shards: u8) -> Self {
        Self {
            block_id,
            order_seq,
            data_shards,
            parity_shards,
            parity_stride: None,
            present: [false; MAX_DATA_SHARDS + MAX_PARITY_SHARDS],
            delivered: [false; MAX_DATA_SHARDS],
            shards: core::array::from_fn(|_| Vec::new()),
        }
    }

    fn has_missing_data(&self) -> bool {
        let k = usize::from(self.data_shards);
        let mut i = 0usize;
        while i < k {
            if !self.delivered[i] {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Bounded-memory (`<= 8` active blocks) systematic erasure FEC receiver.
///
/// Delivers arriving data shards immediately without reordering and injects ONLY
/// newly recovered missing data shards once enough parity shards arrive.
#[derive(Debug, Clone)]
pub struct L3ErasureFecReceiver {
    slots: [Option<RxFecBlock>; FEC_RX_RING_CAP],
    next_order_seq: u64,
    retired: [Option<u32>; FEC_RETIRED_CAP],
    retired_cursor: usize,
    decoder: FecTurboDecoder,
    stats: FecLiveStats,
}

impl Default for L3ErasureFecReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl L3ErasureFecReceiver {
    /// Creates an empty receiver with an 8-block bounded active ring.
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| None),
            next_order_seq: 1,
            retired: [None; FEC_RETIRED_CAP],
            retired_cursor: 0,
            decoder: FecTurboDecoder::new(),
            stats: FecLiveStats::default(),
        }
    }

    /// Returns live receiver counters (`packets_recovered`, `unrecoverable_blocks`).
    pub fn stats(&self) -> FecLiveStats {
        self.stats
    }

    /// Returns current count of active incomplete blocks (`<= FEC_RX_RING_CAP`).
    pub fn active_block_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    fn is_retired(&self, block_id: u32) -> bool {
        self.retired.iter().any(|r| *r == Some(block_id))
    }

    fn retire_block(&mut self, block_id: u32) {
        if let Some(slot) = self.retired.get_mut(self.retired_cursor) {
            *slot = Some(block_id);
        }
        self.retired_cursor = (self.retired_cursor + 1) % FEC_RETIRED_CAP;
    }

    fn find_or_alloc_slot(
        &mut self,
        block_id: u32,
        data_shards: u8,
        parity_shards: u8,
    ) -> Result<usize, VpnError> {
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_seq = u64::MAX;

        let mut i = 0usize;
        while i < FEC_RX_RING_CAP {
            match self.slots.get(i).and_then(|s| s.as_ref()) {
                Some(blk) => {
                    if blk.block_id == block_id {
                        if blk.data_shards != data_shards || blk.parity_shards != parity_shards {
                            return Err(VpnError::InvalidInput);
                        }
                        return Ok(i);
                    }
                    if blk.order_seq < oldest_seq {
                        oldest_seq = blk.order_seq;
                        oldest_idx = i;
                    }
                }
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(i);
                    }
                }
            }
            i += 1;
        }

        let target_idx = match free_idx {
            Some(idx) => idx,
            None => {
                if let Some(Some(evicted)) = self.slots.get_mut(oldest_idx) {
                    if evicted.has_missing_data() {
                        self.stats.unrecoverable_blocks =
                            self.stats.unrecoverable_blocks.saturating_add(1);
                    }
                    let evicted_id = evicted.block_id;
                    self.retire_block(evicted_id);
                }
                oldest_idx
            }
        };

        let seq = self.next_order_seq;
        self.next_order_seq = self.next_order_seq.saturating_add(1);
        if let Some(slot) = self.slots.get_mut(target_idx) {
            *slot = Some(RxFecBlock::new(block_id, seq, data_shards, parity_shards));
        }
        Ok(target_idx)
    }

    /// Feeds one opened `BVPN0001` payload and its `flags` byte into the FEC receiver.
    ///
    /// Emits `0`, `1`, or up to `m` newly recovered packets into `out_packets` without
    /// duplicating or reordering packets already delivered to the caller.
    pub fn on_wire_payload(
        &mut self,
        flags: u8,
        payload: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
    ) -> Result<(), VpnError> {
        out_packets.clear();
        if (flags & FLAG_FEC_SHARD) == 0 {
            out_packets.push(payload.to_vec());
            return Ok(());
        }

        let (hdr, shard) = decode_fec_shard_frame(payload)?;
        if self.is_retired(hdr.block_id) {
            return Ok(());
        }

        let slot_idx =
            self.find_or_alloc_slot(hdr.block_id, hdr.data_shards, hdr.parity_shards)?;
        let k = usize::from(hdr.data_shards);
        let m = usize::from(hdr.parity_shards);
        let s_idx = usize::from(hdr.shard_idx);

        let should_decode = {
            let blk = self
                .slots
                .get_mut(slot_idx)
                .and_then(|s| s.as_mut())
                .ok_or(VpnError::InvalidInput)?;

            if s_idx < k {
                if !blk.present[s_idx] {
                    blk.present[s_idx] = true;
                    let buf = blk.shards.get_mut(s_idx).ok_or(VpnError::InvalidInput)?;
                    buf.clear();
                    buf.reserve(2 + shard.len());
                    buf.extend_from_slice(&(shard.len() as u16).to_be_bytes());
                    buf.extend_from_slice(shard);
                }
                if !blk.delivered[s_idx] {
                    blk.delivered[s_idx] = true;
                    out_packets.push(shard.to_vec());
                }
            } else {
                let p_stride = usize::from(hdr.block_max_len);
                match blk.parity_stride {
                    None => blk.parity_stride = Some(p_stride),
                    Some(prev) => {
                        if prev != p_stride {
                            return Err(VpnError::InvalidLength);
                        }
                    }
                }
                if !blk.present[s_idx] {
                    blk.present[s_idx] = true;
                    let buf = blk.shards.get_mut(s_idx).ok_or(VpnError::InvalidInput)?;
                    buf.clear();
                    buf.extend_from_slice(shard);
                }
            }

            let mut missing_data = 0usize;
            let mut di = 0usize;
            while di < k {
                if !blk.present[di] {
                    missing_data += 1;
                }
                di += 1;
            }
            let mut avail_parity = 0usize;
            let mut pi = 0usize;
            while pi < m {
                if blk.present[k + pi] {
                    avail_parity += 1;
                }
                pi += 1;
            }
            (missing_data, avail_parity, blk.parity_stride)
        };

        let (missing_data, avail_parity, maybe_stride) = should_decode;
        if missing_data == 0 {
            if let Some(slot) = self.slots.get_mut(slot_idx) {
                *slot = None;
            }
            self.retire_block(hdr.block_id);
            return Ok(());
        }

        if m == 0 || missing_data > avail_parity {
            return Ok(());
        }

        let stride = match maybe_stride {
            Some(s) => s,
            None => return Ok(()),
        };

        let mut decode_input: Vec<Option<Vec<u8>>> = vec![None; k + m];
        {
            let blk = self
                .slots
                .get(slot_idx)
                .and_then(|s| s.as_ref())
                .ok_or(VpnError::InvalidInput)?;
            let mut i = 0usize;
            while i < k {
                if blk.present[i] {
                    let raw = blk.shards.get(i).ok_or(VpnError::InvalidInput)?;
                    if raw.len() > stride {
                        return Err(VpnError::InvalidLength);
                    }
                    let mut padded = vec![0u8; stride];
                    if let Some(dst) = padded.get_mut(0..raw.len()) {
                        dst.copy_from_slice(raw);
                    }
                    if let Some(slot) = decode_input.get_mut(i) {
                        *slot = Some(padded);
                    }
                }
                i += 1;
            }
            let mut p = 0usize;
            while p < m {
                if blk.present[k + p] {
                    let raw = blk.shards.get(k + p).ok_or(VpnError::InvalidInput)?;
                    if raw.len() != stride {
                        return Err(VpnError::InvalidLength);
                    }
                    if let Some(slot) = decode_input.get_mut(k + p) {
                        *slot = Some(raw.clone());
                    }
                }
                p += 1;
            }
        }

        let recovered_all = self.decoder.decode_block(&decode_input, k, m)?;
        {
            let blk = self
                .slots
                .get_mut(slot_idx)
                .and_then(|s| s.as_mut())
                .ok_or(VpnError::InvalidInput)?;
            let mut i = 0usize;
            while i < k {
                if !blk.delivered[i] {
                    let shard_buf = recovered_all.get(i).ok_or(VpnError::InvalidInput)?;
                    if shard_buf.len() < 2 {
                        return Err(VpnError::InvalidLength);
                    }
                    let l0 = *shard_buf.first().ok_or(VpnError::InvalidLength)?;
                    let l1 = *shard_buf.get(1).ok_or(VpnError::InvalidLength)?;
                    let orig_len = usize::from(u16::from_be_bytes([l0, l1]));
                    if orig_len == 0 || 2 + orig_len > stride {
                        return Err(VpnError::InvalidLength);
                    }
                    let pkt = shard_buf
                        .get(2..2 + orig_len)
                        .ok_or(VpnError::InvalidLength)?;
                    out_packets.push(pkt.to_vec());
                    blk.delivered[i] = true;
                    blk.present[i] = true;
                    self.stats.packets_recovered =
                        self.stats.packets_recovered.saturating_add(1);
                }
                i += 1;
            }
        }

        if let Some(slot) = self.slots.get_mut(slot_idx) {
            *slot = None;
        }
        self.retire_block(hdr.block_id);
        Ok(())
    }
}
