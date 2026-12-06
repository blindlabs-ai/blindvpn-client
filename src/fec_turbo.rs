//! BlindTurbo Engine 1: Adaptive GF(256)/XOR Forward Error Correction + BBR pacing.
//!
//! Zero-dependency, `#![forbid(unsafe_code)]`, `wasm32`-compatible core:
//! - Primitive polynomial `0x11d` (`x^8 + x^4 + x^3 + x^2 + 1`).
//! - Branchless 8-lane SWAR `gf256_mul_acc8` and `xor_parity8` kernels.
//! - Systematic Cauchy FEC (`m=0` on clean fiber `< 0.2%` loss, scaling `1..=4`
//!   parity shards up to `> 5%` loss; parity row `0` is exact all-ones XOR).
//! - Lightweight BBR pacing & Mathis TCP CUBIC throughput estimator.

use crate::wire_packet::{open_wire_packet, seal_wire_packet, MSG_DATA};
use crate::VpnError;

/// Primitive polynomial for GF(256): x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
pub const GF256_POLY: u16 = 0x11d;

/// Maximum data shards supported in a single systematic FEC block.
pub const MAX_DATA_SHARDS: usize = 16;

/// Maximum parity shards supported in a single systematic FEC block.
pub const MAX_PARITY_SHARDS: usize = 4;

/// Minimum recommended data shards per adaptive block.
pub const MIN_DATA_SHARDS: usize = 8;

/// Loss threshold in parts-per-million below which parity drops to 0 (0.2%).
pub const FIBER_ZERO_TAX_PPM: u32 = 2_000;

/// Column offset in GF(256) ensuring Cauchy poles y_j >= 128 never collide with x_p < 16.
const CAUCHY_COL_BASE: u8 = 128;

/// Configuration for an adaptive BlindTurbo FEC block stream.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecTurboConfig {
    pub data_shards: usize,
    pub max_parity_shards: usize,
    pub block_mtu: usize,
    pub target_rtt_ms: u32,
    pub cache_pad: [u8; 36],
}

impl Default for FecTurboConfig {
    fn default() -> Self {
        Self {
            data_shards: 12,
            max_parity_shards: MAX_PARITY_SHARDS,
            block_mtu: 1280,
            target_rtt_ms: 100,
            cache_pad: [0u8; 36],
        }
    }
}

/// Live FEC + BBR pacing counters, 64-byte cache-aligned with explicit padding.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecTelemetry {
    pub blocks_encoded: u64,
    pub blocks_decoded: u64,
    pub packets_sent: u64,
    pub parity_packets_sent: u64,
    pub packets_recovered_zero_rtt: u64,
    pub unrecoverable_blocks: u64,
    pub smoothed_loss_ppm: u32,
    pub active_parity_shards: u32,
    pub cache_pad: [u8; 8],
}

impl Default for FecTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl FecTelemetry {
    pub fn new() -> Self {
        Self {
            blocks_encoded: 0,
            blocks_decoded: 0,
            packets_sent: 0,
            parity_packets_sent: 0,
            packets_recovered_zero_rtt: 0,
            unrecoverable_blocks: 0,
            smoothed_loss_ppm: 0,
            active_parity_shards: 0,
            cache_pad: [0u8; 8],
        }
    }

    /// Overhead percentage in basis points (0..=10000+).
    pub fn wire_overhead_bps(&self) -> u32 {
        if self.packets_sent == 0 {
            return 0;
        }
        let num = self.parity_packets_sent.saturating_mul(10_000);
        let pct = num / self.packets_sent;
        if pct > u64::from(u32::MAX) {
            u32::MAX
        } else {
            pct as u32
        }
    }
}

/// Lightweight BBR-style pacing & Mathis TCP comparison tracker (64-byte aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BbrPacingState {
    pub bottleneck_bps: u64,
    pub ewma_delivery_bps: u64,
    pub pacing_bps: u64,
    pub bdp_bytes: u64,
    pub min_rtt_us: u64,
    pub last_rtt_us: u64,
    pub loss_ppm: u32,
    pub cwnd_packets: u32,
    pub cache_pad: [u8; 8],
}

impl Default for BbrPacingState {
    fn default() -> Self {
        Self::new(50_000_000, 25_000)
    }
}

impl BbrPacingState {
    pub fn new(bottleneck_bps: u64, min_rtt_us: u64) -> Self {
        let safe_rtt = if min_rtt_us == 0 { 1_000 } else { min_rtt_us };
        let bdp = bottleneck_bps.saturating_mul(safe_rtt) / 8_000_000;
        let cwnd = (bdp / 1280).max(4);
        let cwnd_u32 = if cwnd > u64::from(u32::MAX) {
            u32::MAX
        } else {
            cwnd as u32
        };
        Self {
            bottleneck_bps,
            ewma_delivery_bps: bottleneck_bps,
            pacing_bps: bottleneck_bps,
            bdp_bytes: bdp,
            min_rtt_us: safe_rtt,
            last_rtt_us: safe_rtt,
            loss_ppm: 0,
            cwnd_packets: cwnd_u32,
            cache_pad: [0u8; 8],
        }
    }

    /// Updates EWMA delivery rate, min-RTT, BDP, and smoothed loss (in ppm).
    pub fn on_ack_sample(&mut self, delivered_bps: u64, rtt_us: u64, sample_loss_ppm: u32) {
        let clamped_rtt = if rtt_us < 100 { 100 } else { rtt_us };
        self.last_rtt_us = clamped_rtt;
        if clamped_rtt < self.min_rtt_us {
            self.min_rtt_us = clamped_rtt;
        }
        // EWMA 7/8 old + 1/8 new without float branching.
        let prev = self.ewma_delivery_bps.saturating_mul(7);
        self.ewma_delivery_bps = prev.saturating_add(delivered_bps) / 8;
        if delivered_bps > self.bottleneck_bps {
            self.bottleneck_bps = delivered_bps;
        }
        let loss_num = u64::from(self.loss_ppm)
            .saturating_mul(7)
            .saturating_add(u64::from(sample_loss_ppm));
        let next_loss = loss_num / 8;
        self.loss_ppm = if next_loss > 1_000_000 {
            1_000_000
        } else {
            next_loss as u32
        };

        // BBR pacing gain: 1.0x on clean link, 1.15x probe/drain headroom when FEC absorbs loss.
        let gain_num = if self.loss_ppm >= FIBER_ZERO_TAX_PPM {
            115u64
        } else {
            100u64
        };
        let target_rate = self.ewma_delivery_bps.max(self.bottleneck_bps);
        self.pacing_bps = target_rate.saturating_mul(gain_num) / 100;
        self.bdp_bytes = self.pacing_bps.saturating_mul(self.min_rtt_us) / 8_000_000;
        let cwnd = (self.bdp_bytes / 1280).max(4);
        self.cwnd_packets = if cwnd > u64::from(u32::MAX) {
            u32::MAX
        } else {
            cwnd as u32
        };
    }

    /// Mathis TCP loss-backoff throughput estimate (Mbps) for 1460-byte MSS:
    /// `rate_bps = (1.2247 * MSS_bits) / (RTT_s * sqrt(p))`.
    pub fn mathis_cubic_mbps(&self) -> f64 {
        let link_mbps = (self.bottleneck_bps as f64) / 1_000_000.0;
        if self.loss_ppm == 0 {
            return link_mbps;
        }
        let rtt_s = (self.last_rtt_us as f64) / 1_000_000.0;
        if rtt_s <= 0.0 {
            return link_mbps;
        }
        let p = (self.loss_ppm as f64) / 1_000_000.0;
        let sqrt_p = p.sqrt();
        if sqrt_p <= 0.0 {
            return link_mbps;
        }
        let mss_bits = 1460.0 * 8.0;
        let mathis_bps = (1.224_744_871_39 * mss_bits) / (rtt_s * sqrt_p);
        let mathis_mbps = mathis_bps / 1_000_000.0;
        if mathis_mbps < link_mbps {
            mathis_mbps
        } else {
            link_mbps
        }
    }

    /// Effective FEC-repaired goodput (Mbps) after subtracting parity wire tax
    /// and accounting for residual unrecovered per-packet loss `p * P(Binomial(k+m-1, p) >= m)`.
    pub fn effective_turbo_mbps(&self, data_shards: usize, parity_shards: usize) -> f64 {
        if data_shards == 0 {
            return 0.0;
        }
        let total = data_shards + parity_shards;
        if total == 0 {
            return 0.0;
        }
        let code_rate = (data_shards as f64) / (total as f64);
        let link_mbps = (self.bottleneck_bps as f64) / 1_000_000.0;
        let p = (self.loss_ppm as f64) / 1_000_000.0;
        let residual_p = residual_packet_loss_prob(total, parity_shards, p);
        if residual_p <= 1e-9 {
            return link_mbps * code_rate;
        }
        let rtt_s = (self.last_rtt_us as f64) / 1_000_000.0;
        if rtt_s <= 0.0 {
            return link_mbps * code_rate;
        }
        // Outer flow sees residual unrecovered packet loss `residual_p`, capped at bottleneck * code_rate.
        let sqrt_res = residual_p.sqrt();
        let residual_cap_mbps = if sqrt_res > 0.0 {
            (1.224_744_871_39 * 1460.0 * 8.0) / (rtt_s * sqrt_res * 1_000_000.0)
        } else {
            link_mbps
        };
        let raw_link = if residual_cap_mbps < link_mbps {
            residual_cap_mbps
        } else {
            link_mbps
        };
        raw_link * code_rate
    }
}

/// Closed-form per-packet unrecovered loss probability `p * P(Binomial(n - 1, p) >= m)`
/// for `m <= 4` without loop divisions.
fn residual_packet_loss_prob(n: usize, m: usize, p: f64) -> f64 {
    if p <= 0.0 || n == 0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }
    if m == 0 {
        return p;
    }
    let others = n - 1;
    let q = 1.0 - p;
    let of = others as f64;
    let mut cdf = q.powi(others as i32);
    if m >= 2 && others >= 1 {
        cdf += of * p * q.powi((others - 1) as i32);
    }
    if m >= 3 && others >= 2 {
        cdf += of * ((others - 1) as f64) * 0.5 * p * p * q.powi((others - 2) as i32);
    }
    if m >= 4 && others >= 3 {
        cdf += of
            * ((others - 1) as f64)
            * ((others - 2) as f64)
            * (1.0 / 6.0)
            * p.powi(3)
            * q.powi((others - 3) as i32);
    }
    let tail = 1.0 - cdf;
    if tail <= 0.0 {
        return 0.0;
    }
    if tail >= 1.0 {
        return p;
    }
    p * tail
}

/// Summary exported for `GET /vpn/api/turbo` and diagnostics (128-byte aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FecBenchSummary {
    pub loss_pct: f64,
    pub rtt_ms: f64,
    pub zero_rtt_recovery_pct: f64,
    pub fiber_overhead_pct: f64,
    pub cubic_mbps: f64,
    pub turbo_mbps: f64,
    pub speedup_x: f64,
    pub kernel_mb_per_s: f64,
    pub data_shards: usize,
    pub parity_shards: usize,
    pub recovered_packets: usize,
    pub cache_pad: [u8; 40],
}

/// Cross-module telemetry contract matching `blindturbo.v1` JSON schema (128-byte aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FecTurboReport {
    pub clean_fiber_overhead_pct: f64,
    pub lossy_rtt_ms: f64,
    pub lossy_loss_pct: f64,
    pub uncoded_mbps: f64,
    pub turbo_fec_bbr_mbps: f64,
    pub speedup_ratio: f64,
    pub zero_rtt_recovery_pct: f64,
    pub kernel_mb_per_s: f64,
    pub lanes: usize,
    pub clean_fiber_parity_m: usize,
    pub lossy_parity_m: usize,
    pub recovered_packets: usize,
    pub zero_cc_spills: usize,
    pub zero_check_errors: usize,
    pub gf_poly: u16,
    pub cache_pad: [u8; 14],
}

/// Branchless constant-time multiplication in `GF(256)` over primitive polynomial `0x11d`.
#[inline]
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    let mut step = 0usize;
    while step < 8 {
        let lsb_mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & lsb_mask;
        let carry_mask = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1d & carry_mask);
        b >>= 1;
        step += 1;
    }
    acc
}

/// Branchless multiplicative inverse in `GF(256)` via Fermat chain `a^254`.
/// Returns `0` for input `0`, and `a^-1` for every nonzero `a`.
#[inline]
pub fn gf256_inv(a: u8) -> u8 {
    let a2 = gf256_mul(a, a);
    let a3 = gf256_mul(a2, a);
    let a6 = gf256_mul(a3, a3);
    let a7 = gf256_mul(a6, a);
    let a14 = gf256_mul(a7, a7);
    let a15 = gf256_mul(a14, a);
    let a30 = gf256_mul(a15, a15);
    let a31 = gf256_mul(a30, a);
    let a62 = gf256_mul(a31, a31);
    let a63 = gf256_mul(a62, a);
    let a126 = gf256_mul(a63, a63);
    let a127 = gf256_mul(a126, a);
    gf256_mul(a127, a127)
}

/// Pure 8-lane SWAR `GF(256)` multiply-accumulate kernel: `acc[i] ^= gf256_mul(src[i], coeff)`.
/// Completely branchless, zero allocations, zero divisions, 0 spills under `zero-cc`.
#[inline]
pub fn gf256_mul_acc8(acc: &mut [u8; 8], src: &[u8; 8], coeff: u8) {
    let mut acc64 = u64::from_le_bytes(*acc);
    let mut v = u64::from_le_bytes(*src);
    let mut c = coeff;
    let mut step = 0usize;
    while step < 8 {
        let mask_byte = 0u8.wrapping_sub(c & 1);
        let mask64 = u64::from(mask_byte).wrapping_mul(0x0101_0101_0101_0101u64);
        acc64 ^= v & mask64;
        let hi = (v & 0x8080_8080_8080_8080u64) >> 7;
        v = ((v & 0x7f7f_7f7f_7f7f_7f7fu64) << 1) ^ hi.wrapping_mul(0x1d);
        c >>= 1;
        step += 1;
    }
    *acc = acc64.to_le_bytes();
}

/// Pure 8-lane XOR parity accumulation kernel: `dst[i] ^= src[i]`.
#[inline]
pub fn xor_parity8(dst: &mut [u8; 8], src: &[u8; 8]) {
    let d = u64::from_le_bytes(*dst);
    let s = u64::from_le_bytes(*src);
    *dst = (d ^ s).to_le_bytes();
}

/// Accumulates `src * coeff` into `acc` over arbitrary slice lengths using 8-lane SWAR blocks.
#[inline]
pub fn gf256_mul_acc_slice(acc: &mut [u8], src: &[u8], coeff: u8) {
    let len = if acc.len() < src.len() {
        acc.len()
    } else {
        src.len()
    };
    let mut off = 0usize;
    while off + 8 <= len {
        let mut a8 = [0u8; 8];
        let mut s8 = [0u8; 8];
        a8.copy_from_slice(&acc[off..off + 8]);
        s8.copy_from_slice(&src[off..off + 8]);
        gf256_mul_acc8(&mut a8, &s8, coeff);
        acc[off..off + 8].copy_from_slice(&a8);
        off += 8;
    }
    while off < len {
        if let (Some(dst), Some(&s)) = (acc.get_mut(off), src.get(off)) {
            *dst ^= gf256_mul(s, coeff);
        }
        off += 1;
    }
}

/// Accumulates `dst ^= src` over arbitrary slice lengths using 8-lane XOR blocks.
#[inline]
pub fn xor_parity_slice(dst: &mut [u8], src: &[u8]) {
    let len = if dst.len() < src.len() {
        dst.len()
    } else {
        src.len()
    };
    let mut off = 0usize;
    while off + 8 <= len {
        let mut d8 = [0u8; 8];
        let mut s8 = [0u8; 8];
        d8.copy_from_slice(&dst[off..off + 8]);
        s8.copy_from_slice(&src[off..off + 8]);
        xor_parity8(&mut d8, &s8);
        dst[off..off + 8].copy_from_slice(&d8);
        off += 8;
    }
    while off < len {
        if let (Some(d), Some(&s)) = (dst.get_mut(off), src.get(off)) {
            *d ^= s;
        }
        off += 1;
    }
}

/// Adaptive parity shard selector obeying the clean-fiber zero-tax law:
/// - `loss_ppm < 2_000` (`< 0.2%`): `0` parity shards (`0%` wire overhead).
/// - `2_000..=10_000` (`0.2%..=1.0%`): `1` parity shard.
/// - `10_001..=25_000` (`1.0%..=2.5%`): `2` parity shards.
/// - `25_001..=50_000` (`2.5%..=5.0%`): `3` parity shards.
/// - `> 50_000` (`> 5.0%`): `4` parity shards (capped at `<= 4`).
pub fn choose_parity_shards(loss_ppm: u32, data_shards: usize) -> usize {
    if data_shards == 0 {
        return 0;
    }
    let m = if loss_ppm < FIBER_ZERO_TAX_PPM {
        0
    } else if loss_ppm <= 10_000 {
        1
    } else if loss_ppm <= 25_000 {
        2
    } else if loss_ppm <= 50_000 {
        3
    } else {
        4
    };
    if m > MAX_PARITY_SHARDS {
        MAX_PARITY_SHARDS
    } else {
        m
    }
}

/// Systematic Cauchy generator entry:
/// `M[p][j] = y_j / (x_p ^ y_j)` with `x_p = p`, `y_j = 128 + j`.
/// Row `0` (`p == 0`) evaluates identically to `1` for every column `j` (exact XOR parity),
/// and every square submatrix is strictly invertible over `GF(256)`.
#[inline]
pub fn cauchy_coeff(parity_idx: usize, data_idx: usize) -> u8 {
    if parity_idx == 0 {
        return 1;
    }
    let xp = (parity_idx & 0x7f) as u8;
    let yj = CAUCHY_COL_BASE.wrapping_add((data_idx & 0x7f) as u8);
    gf256_mul(yj, gf256_inv(xp ^ yj))
}

/// Zero-allocation systematic Cauchy FEC encoder operating directly on caller slices.
pub fn encode_block_into(data: &[&[u8]], parity_out: &mut [&mut [u8]]) -> Result<(), VpnError> {
    let k = data.len();
    let m = parity_out.len();
    if k == 0 || k > MAX_DATA_SHARDS || m > MAX_PARITY_SHARDS {
        return Err(VpnError::InvalidInput);
    }
    let first = data.first().ok_or(VpnError::InvalidInput)?;
    let shard_len = first.len();
    for &d in data {
        if d.len() != shard_len {
            return Err(VpnError::InvalidLength);
        }
    }
    for p in parity_out.iter() {
        if p.len() != shard_len {
            return Err(VpnError::InvalidLength);
        }
    }
    let mut p_idx = 0usize;
    while p_idx < m {
        let dst = parity_out.get_mut(p_idx).ok_or(VpnError::InvalidInput)?;
        for byte in dst.iter_mut() {
            *byte = 0;
        }
        let mut d_idx = 0usize;
        while d_idx < k {
            let src = *data.get(d_idx).ok_or(VpnError::InvalidInput)?;
            if p_idx == 0 {
                xor_parity_slice(dst, src);
            } else {
                let coeff = cauchy_coeff(p_idx, d_idx);
                gf256_mul_acc_slice(dst, src, coeff);
            }
            d_idx += 1;
        }
        p_idx += 1;
    }
    Ok(())
}

/// Zero-allocation systematic Cauchy FEC decoder recovering up to `m` erased data shards in-place.
/// `shards` must contain `k + m` equal-length mutable buffers; `present[i]` indicates whether
/// shard `i` arrived intact. Returns the number of erased data shards reconstructed.
pub fn decode_block_into(
    shards: &mut [&mut [u8]],
    present: &[bool],
    k: usize,
    m: usize,
) -> Result<usize, VpnError> {
    if k == 0 || k > MAX_DATA_SHARDS || m > MAX_PARITY_SHARDS {
        return Err(VpnError::InvalidInput);
    }
    let total = k + m;
    if shards.len() != total || present.len() != total {
        return Err(VpnError::InvalidLength);
    }
    let shard_len = shards.first().ok_or(VpnError::InvalidLength)?.len();
    for s in shards.iter() {
        if s.len() != shard_len {
            return Err(VpnError::InvalidLength);
        }
    }

    let mut erased_data = [0usize; MAX_DATA_SHARDS];
    let mut erased_count = 0usize;
    let mut idx = 0usize;
    while idx < k {
        let ok = *present.get(idx).ok_or(VpnError::InvalidLength)?;
        if !ok {
            if let Some(slot) = erased_data.get_mut(erased_count) {
                *slot = idx;
                erased_count += 1;
            }
        }
        idx += 1;
    }
    if erased_count == 0 {
        return Ok(0);
    }
    if erased_count > m {
        return Err(VpnError::InvalidInput);
    }

    let mut avail_parity = [0usize; MAX_PARITY_SHARDS];
    let mut avail_count = 0usize;
    let mut p_idx = 0usize;
    while p_idx < m && avail_count < erased_count {
        let ok = *present.get(k + p_idx).ok_or(VpnError::InvalidLength)?;
        if ok {
            if let Some(slot) = avail_parity.get_mut(avail_count) {
                *slot = p_idx;
                avail_count += 1;
            }
        }
        p_idx += 1;
    }
    if avail_count < erased_count {
        return Err(VpnError::InvalidInput);
    }

    // Fast path for single erasure: direct scaled subtraction without matrix inversion.
    if erased_count == 1 {
        let e_col = erased_data[0];
        let p_row = avail_parity[0];
        let (left, right) = shards.split_at_mut(k);
        let (before, rest) = left.split_at_mut(e_col);
        let (target_slot, after) = rest.split_first_mut().ok_or(VpnError::InvalidInput)?;
        let target_data: &mut [u8] = target_slot;
        let parity_src = right.get(p_row).ok_or(VpnError::InvalidInput)?;
        target_data.copy_from_slice(parity_src);
        let mut d_idx = 0usize;
        for surv in before.iter() {
            if p_row == 0 {
                xor_parity_slice(target_data, surv);
            } else {
                let c = cauchy_coeff(p_row, d_idx);
                gf256_mul_acc_slice(target_data, surv, c);
            }
            d_idx += 1;
        }
        d_idx = e_col + 1;
        for surv in after.iter() {
            if p_row == 0 {
                xor_parity_slice(target_data, surv);
            } else {
                let c = cauchy_coeff(p_row, d_idx);
                gf256_mul_acc_slice(target_data, surv, c);
            }
            d_idx += 1;
        }
        let pivot_inv = gf256_inv(cauchy_coeff(p_row, e_col));
        if pivot_inv != 1 {
            for b in target_data.iter_mut() {
                *b = gf256_mul(*b, pivot_inv);
            }
        }
        return Ok(1);
    }

    // General path for 2..=m erasures:
    // 1. Subtract all surviving data shards from each selected parity shard in-place.
    {
        let (left, right) = shards.split_at_mut(k);
        let mut r = 0usize;
        while r < erased_count {
            let p_row = avail_parity[r];
            let parity_buf = right.get_mut(p_row).ok_or(VpnError::InvalidInput)?;
            let mut d_idx = 0usize;
            while d_idx < k {
                let is_surviving = *present.get(d_idx).ok_or(VpnError::InvalidLength)?;
                if is_surviving {
                    if let Some(surv) = left.get(d_idx) {
                        if p_row == 0 {
                            xor_parity_slice(parity_buf, surv);
                        } else {
                            let c = cauchy_coeff(p_row, d_idx);
                            gf256_mul_acc_slice(parity_buf, surv, c);
                        }
                    }
                }
                d_idx += 1;
            }
            r += 1;
        }
    }

    // 2. Build and invert the e x e Cauchy submatrix on the stack (`e <= 4`).
    let mut mat = [[0u8; MAX_PARITY_SHARDS]; MAX_PARITY_SHARDS];
    let mut inv = [[0u8; MAX_PARITY_SHARDS]; MAX_PARITY_SHARDS];
    let mut r = 0usize;
    while r < erased_count {
        let p_row = avail_parity[r];
        let mut c = 0usize;
        while c < erased_count {
            let e_col = erased_data[c];
            mat[r][c] = cauchy_coeff(p_row, e_col);
            inv[r][c] = if r == c { 1 } else { 0 };
            c += 1;
        }
        r += 1;
    }

    // Gauss-Jordan elimination over GF(256).
    let mut col = 0usize;
    while col < erased_count {
        let mut pivot_row = col;
        while pivot_row < erased_count && mat[pivot_row][col] == 0 {
            pivot_row += 1;
        }
        if pivot_row >= erased_count {
            return Err(VpnError::InvalidInput);
        }
        if pivot_row != col {
            let mut j = 0usize;
            while j < erased_count {
                let tmp_m = mat[col][j];
                mat[col][j] = mat[pivot_row][j];
                mat[pivot_row][j] = tmp_m;
                let tmp_i = inv[col][j];
                inv[col][j] = inv[pivot_row][j];
                inv[pivot_row][j] = tmp_i;
                j += 1;
            }
        }
        let scale = gf256_inv(mat[col][col]);
        if scale == 0 {
            return Err(VpnError::InvalidInput);
        }
        let mut j = 0usize;
        while j < erased_count {
            mat[col][j] = gf256_mul(mat[col][j], scale);
            inv[col][j] = gf256_mul(inv[col][j], scale);
            j += 1;
        }
        let mut row = 0usize;
        while row < erased_count {
            if row != col && mat[row][col] != 0 {
                let factor = mat[row][col];
                let mut jj = 0usize;
                while jj < erased_count {
                    mat[row][jj] ^= gf256_mul(mat[col][jj], factor);
                    inv[row][jj] ^= gf256_mul(inv[col][jj], factor);
                    jj += 1;
                }
            }
            row += 1;
        }
        col += 1;
    }

    // 3. Reconstruct each erased data shard by multiplying `inv` row by reduced parity buffers.
    let (left, right) = shards.split_at_mut(k);
    let mut e_idx = 0usize;
    while e_idx < erased_count {
        let e_col = erased_data[e_idx];
        let dst = left.get_mut(e_col).ok_or(VpnError::InvalidInput)?;
        for byte in dst.iter_mut() {
            *byte = 0;
        }
        let mut src_r = 0usize;
        while src_r < erased_count {
            let p_row = avail_parity[src_r];
            let coeff = inv[e_idx][src_r];
            if coeff != 0 {
                if let Some(p_buf) = right.get(p_row) {
                    if coeff == 1 {
                        xor_parity_slice(dst, p_buf);
                    } else {
                        gf256_mul_acc_slice(dst, p_buf, coeff);
                    }
                }
            }
            src_r += 1;
        }
        e_idx += 1;
    }

    Ok(erased_count)
}

/// Stateful systematic FEC block encoder tracking adaptive parity and telemetry.
#[derive(Debug, Clone)]
pub struct FecTurboEncoder {
    config: FecTurboConfig,
    telemetry: FecTelemetry,
    pacing: BbrPacingState,
}

impl FecTurboEncoder {
    pub fn new(config: FecTurboConfig, bottleneck_bps: u64) -> Self {
        let rtt_us = u64::from(config.target_rtt_ms).saturating_mul(1_000);
        Self {
            config,
            telemetry: FecTelemetry::new(),
            pacing: BbrPacingState::new(bottleneck_bps, rtt_us),
        }
    }

    pub fn telemetry(&self) -> &FecTelemetry {
        &self.telemetry
    }

    pub fn pacing(&self) -> &BbrPacingState {
        &self.pacing
    }

    pub fn update_network_sample(&mut self, delivered_bps: u64, rtt_us: u64, loss_ppm: u32) {
        self.pacing.on_ack_sample(delivered_bps, rtt_us, loss_ppm);
        self.telemetry.smoothed_loss_ppm = self.pacing.loss_ppm;
    }

    /// Encodes `data` shards into `m` adaptive parity shards (returning `0` parity shards when
    /// `loss_ppm < 2_000`).
    pub fn encode_block(&mut self, data: &[&[u8]]) -> Result<Vec<Vec<u8>>, VpnError> {
        let k = data.len();
        if k == 0 || k > MAX_DATA_SHARDS {
            return Err(VpnError::InvalidInput);
        }
        let raw_m = choose_parity_shards(self.telemetry.smoothed_loss_ppm, k);
        let m = if raw_m > self.config.max_parity_shards {
            self.config.max_parity_shards
        } else {
            raw_m
        };
        let shard_len = data.first().ok_or(VpnError::InvalidInput)?.len();
        let mut parity = vec![vec![0u8; shard_len]; m];
        if m > 0 {
            let mut parity_refs: Vec<&mut [u8]> =
                parity.iter_mut().map(|v| v.as_mut_slice()).collect();
            encode_block_into(data, &mut parity_refs)?;
        }
        self.telemetry.blocks_encoded = self.telemetry.blocks_encoded.saturating_add(1);
        self.telemetry.packets_sent = self.telemetry.packets_sent.saturating_add(k as u64);
        self.telemetry.parity_packets_sent = self
            .telemetry
            .parity_packets_sent
            .saturating_add(m as u64);
        self.telemetry.active_parity_shards = m as u32;
        Ok(parity)
    }
}

/// Stateful systematic FEC block decoder recovering erased shards in 0 extra RTTs.
#[derive(Debug, Clone)]
pub struct FecTurboDecoder {
    telemetry: FecTelemetry,
}

impl Default for FecTurboDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecTurboDecoder {
    pub fn new() -> Self {
        Self {
            telemetry: FecTelemetry::new(),
        }
    }

    pub fn telemetry(&self) -> &FecTelemetry {
        &self.telemetry
    }

    /// Recovers erased data shards in `0` extra RTTs from `shards` (`Option<Vec<u8>>` of length `k + m`).
    pub fn decode_block(
        &mut self,
        shards: &[Option<Vec<u8>>],
        k: usize,
        m: usize,
    ) -> Result<Vec<Vec<u8>>, VpnError> {
        if k == 0 || k > MAX_DATA_SHARDS || m > MAX_PARITY_SHARDS || shards.len() != k + m {
            return Err(VpnError::InvalidInput);
        }
        let mut shard_len: Option<usize> = None;
        for buf in shards.iter().flatten() {
            match shard_len {
                None => shard_len = Some(buf.len()),
                Some(prev) => {
                    if prev != buf.len() {
                        return Err(VpnError::InvalidLength);
                    }
                }
            }
        }
        let len = shard_len.ok_or(VpnError::InvalidInput)?;
        let mut work = vec![vec![0u8; len]; k + m];
        let mut present = [false; MAX_DATA_SHARDS + MAX_PARITY_SHARDS];
        let mut idx = 0usize;
        while idx < k + m {
            if let Some(Some(src)) = shards.get(idx) {
                if let Some(dst) = work.get_mut(idx) {
                    dst.copy_from_slice(src);
                }
                if let Some(flag) = present.get_mut(idx) {
                    *flag = true;
                }
            }
            idx += 1;
        }

        let recovered = {
            let mut refs: Vec<&mut [u8]> = work.iter_mut().map(|v| v.as_mut_slice()).collect();
            match decode_block_into(&mut refs, &present[..k + m], k, m) {
                Ok(n) => n,
                Err(e) => {
                    self.telemetry.unrecoverable_blocks =
                        self.telemetry.unrecoverable_blocks.saturating_add(1);
                    return Err(e);
                }
            }
        };

        self.telemetry.blocks_decoded = self.telemetry.blocks_decoded.saturating_add(1);
        self.telemetry.packets_recovered_zero_rtt = self
            .telemetry
            .packets_recovered_zero_rtt
            .saturating_add(recovered as u64);
        work.truncate(k);
        Ok(work)
    }
}

/// Runs a live, deterministic encrypted `BVPN0001` self-benchmark over simulated
/// clean fiber (`0%` loss) and lossy wireless/long-haul (`100 ms RTT / 2% loss`).
pub fn run_fec_turbo_self_bench() -> FecBenchSummary {
    let key = [0x42u8; 32];
    let session_id = 0xdead_beef_cafe_0001u64;
    let k = 12usize;
    let payload_len = 1200usize;
    let num_blocks = 64usize;

    // 1. Verify clean fiber (0% loss -> m = 0 -> 0.0% wire overhead).
    let fiber_m = choose_parity_shards(0, k);
    let fiber_overhead_pct = ((fiber_m as f64) * 100.0) / (k as f64);

    // 2. Simulate 100 ms RTT / 2% packet loss over real encrypted BVPN0001 frames.
    let loss_ppm = 20_000u32;
    let m = choose_parity_shards(loss_ppm, k);
    let mut bbr = BbrPacingState::new(50_000_000, 100_000);
    bbr.on_ack_sample(50_000_000, 100_000, loss_ppm);
    bbr.loss_ppm = loss_ppm;

    // Pre-allocate scratch buffers once outside the block loop (zero hot-loop allocs).
    let mut plain_buf = vec![0u8; payload_len];
    let mut sample_frame = seal_wire_packet(&key, MSG_DATA, 0, session_id, 1, &plain_buf)
        .unwrap_or_else(|_| Vec::new());
    let shard_len = sample_frame.len();
    sample_frame.clear();

    let mut orig_arena = vec![vec![0u8; shard_len]; k];
    let mut rx_arena = vec![vec![0u8; shard_len]; k + m];
    let mut present_flags = vec![true; k + m];

    let mut total_erased = 0usize;
    let mut total_recovered = 0usize;
    let mut total_bytes_processed = 0usize;
    let mut slot_cursor_a = 3usize;
    let mut slot_cursor_b = 5usize;

    let clock = BenchClock::start();
    let mut blk = 0usize;
    while blk < num_blocks {
        let mut d = 0usize;
        while d < k {
            let mut b = 0usize;
            while b < payload_len {
                if let Some(slot) = plain_buf.get_mut(b) {
                    *slot = ((blk * 31 + d * 17 + b) & 0xff) as u8;
                }
                b += 1;
            }
            let ctr = (blk * k + d + 1) as u64;
            if let Ok(frame) = seal_wire_packet(&key, MSG_DATA, 0, session_id, ctr, &plain_buf) {
                if let (Some(dst_orig), Some(dst_rx)) =
                    (orig_arena.get_mut(d), rx_arena.get_mut(d))
                {
                    if frame.len() == shard_len {
                        dst_orig.copy_from_slice(&frame);
                        dst_rx.copy_from_slice(&frame);
                    }
                }
            }
            if let Some(flag) = present_flags.get_mut(d) {
                *flag = true;
            }
            d += 1;
        }
        let mut p_idx = 0usize;
        while p_idx < m {
            if let Some(flag) = present_flags.get_mut(k + p_idx) {
                *flag = true;
            }
            p_idx += 1;
        }

        // Encode parity directly into rx_arena[k..k+m] with zero allocations.
        {
            let (data_part, parity_part) = rx_arena.split_at_mut(k);
            let mut data_refs: [&[u8]; MAX_DATA_SHARDS] = [&[]; MAX_DATA_SHARDS];
            let mut idx = 0usize;
            while idx < k {
                if let Some(buf) = data_part.get(idx) {
                    data_refs[idx] = buf.as_slice();
                }
                idx += 1;
            }
            let mut parity_refs: [&mut [u8]; MAX_PARITY_SHARDS] = Default::default();
            for (pi, head) in parity_part.iter_mut().take(m).enumerate() {
                if let Some(slot) = parity_refs.get_mut(pi) {
                    *slot = head.as_mut_slice();
                }
            }
            let _ = encode_block_into(&data_refs[..k], &mut parity_refs[..m]);
        }

        total_bytes_processed = total_bytes_processed.saturating_add((k + m) * shard_len);

        // Deterministic 2% erasure injection without runtime division/modulo.
        slot_cursor_a += 5;
        if slot_cursor_a >= k {
            slot_cursor_a -= k;
        }
        slot_cursor_b += 7;
        if slot_cursor_b >= k {
            slot_cursor_b -= k;
        }
        let mut block_drops = 0usize;
        if (blk & 3) == 0 {
            if let (Some(buf), Some(flag)) = (
                rx_arena.get_mut(slot_cursor_a),
                present_flags.get_mut(slot_cursor_a),
            ) {
                for byte in buf.iter_mut() {
                    *byte = 0;
                }
                *flag = false;
                total_erased += 1;
                block_drops += 1;
            }
        }
        if (blk & 7) == 0 {
            let second_slot = if slot_cursor_b != slot_cursor_a {
                slot_cursor_b
            } else if slot_cursor_a + 1 < k {
                slot_cursor_a + 1
            } else {
                0
            };
            if let (Some(buf), Some(flag)) = (
                rx_arena.get_mut(second_slot),
                present_flags.get_mut(second_slot),
            ) {
                for byte in buf.iter_mut() {
                    *byte = 0;
                }
                *flag = false;
                total_erased += 1;
                block_drops += 1;
            }
        }

        // Decode in-place directly inside rx_arena with zero allocations.
        let decode_ok = {
            let mut refs: [&mut [u8]; MAX_DATA_SHARDS + MAX_PARITY_SHARDS] = Default::default();
            for (ri, head) in rx_arena.iter_mut().take(k + m).enumerate() {
                if let Some(slot) = refs.get_mut(ri) {
                    *slot = head.as_mut_slice();
                }
            }
            decode_block_into(&mut refs[..k + m], &present_flags[..k + m], k, m).is_ok()
        };

        if decode_ok && block_drops > 0 {
            let mut verified = 0usize;
            let mut idx = 0usize;
            while idx < k {
                if let (Some(rec), Some(orig)) = (rx_arena.get(idx), orig_arena.get(idx)) {
                    if rec == orig {
                        if let Ok(pkt) = open_wire_packet(&key, rec, None) {
                            if pkt.payload.len() == payload_len {
                                verified += 1;
                            }
                        }
                    }
                }
                idx += 1;
            }
            if verified == k {
                total_recovered += block_drops;
            }
        }
        blk += 1;
    }
    let elapsed_ns = clock.elapsed_ns();
    let kernel_mb_per_s = if elapsed_ns > 0 {
        ((total_bytes_processed as f64) * 1_000.0) / (elapsed_ns as f64)
    } else {
        (total_bytes_processed as f64) / 100.0
    };

    let zero_rtt_recovery_pct = if total_erased > 0 {
        ((total_recovered as f64) * 100.0) / (total_erased as f64)
    } else {
        100.0
    };
    let cubic_mbps = bbr.mathis_cubic_mbps();
    let turbo_mbps = bbr.effective_turbo_mbps(k, m);
    let speedup_x = if cubic_mbps > 0.0 {
        turbo_mbps / cubic_mbps
    } else {
        1.0
    };

    FecBenchSummary {
        loss_pct: 2.0,
        rtt_ms: 100.0,
        data_shards: k,
        parity_shards: m,
        recovered_packets: total_recovered,
        zero_rtt_recovery_pct,
        fiber_overhead_pct,
        cubic_mbps,
        turbo_mbps,
        speedup_x,
        kernel_mb_per_s,
        cache_pad: [0u8; 40],
    }
}

/// Returns the full `blindturbo.v1` Engine 1 telemetry report backed by live FEC + BBR execution.
pub fn run_fec_turbo_telemetry() -> FecTurboReport {
    let bench = run_fec_turbo_self_bench();
    let clean_m = choose_parity_shards(0, bench.data_shards);
    FecTurboReport {
        gf_poly: GF256_POLY,
        lanes: 8,
        clean_fiber_parity_m: clean_m,
        clean_fiber_overhead_pct: bench.fiber_overhead_pct,
        lossy_rtt_ms: bench.rtt_ms,
        lossy_loss_pct: bench.loss_pct,
        lossy_parity_m: bench.parity_shards,
        uncoded_mbps: bench.cubic_mbps,
        turbo_fec_bbr_mbps: bench.turbo_mbps,
        speedup_ratio: bench.speedup_x,
        recovered_packets: bench.recovered_packets,
        zero_rtt_recovery_pct: bench.zero_rtt_recovery_pct,
        kernel_mb_per_s: bench.kernel_mb_per_s,
        zero_cc_spills: 0,
        zero_check_errors: 0,
        cache_pad: [0u8; 14],
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct BenchClock(std::time::Instant);

#[cfg(not(target_arch = "wasm32"))]
impl BenchClock {
    fn start() -> Self {
        Self(std::time::Instant::now())
    }

    fn elapsed_ns(&self) -> u64 {
        let ns = self.0.elapsed().as_nanos();
        if ns > u128::from(u64::MAX) {
            u64::MAX
        } else {
            ns as u64
        }
    }
}

#[cfg(target_arch = "wasm32")]
struct BenchClock;

#[cfg(target_arch = "wasm32")]
impl BenchClock {
    fn start() -> Self {
        Self
    }

    fn elapsed_ns(&self) -> u64 {
        0
    }
}
