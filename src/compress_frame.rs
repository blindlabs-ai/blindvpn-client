//! Stateless, entropy-gated pre-AEAD lossless frame compression for BlindVPN.
//!
//! Each frame is compressed independently with zero cross-packet dictionary
//! state (defeating CRIME/BREACH length-oracle attacks). High-entropy payloads
//! (`H >= 7.45 bits/byte`) bypass compression in O(N) with a 1-byte header
//! flag (`0x00`) and zero byte bloat.

use crate::compress_lzss::{decode_lzss, encode_lzss};
use crate::wire_packet::MAX_WIRE_PAYLOAD;
use crate::VpnError;

pub const CODEC_RAW: u8 = 0x00;
pub const CODEC_LZSS: u8 = 0x01;
const MODE_PADDED: u8 = 0x80;
const MODE_RESERVED: u8 = 0x70;
const CODEC_MASK: u8 = 0x0f;

pub const ENTROPY_BYPASS_THRESHOLD: f64 = 7.45;
pub const MIN_COMPRESS_LEN: usize = 24;
pub const DEFAULT_PAD_BUCKET: u16 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressOptions {
    pub enabled: bool,
    pub pad_bucket: u16,
}

impl Default for CompressOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            pad_bucket: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompressStats {
    pub raw_len: usize,
    pub compressed_len: usize,
    pub pre_aead_len: usize,
    pub pad_bytes: usize,
    pub codec_id: u8,
    pub entropy_bits_per_byte: f64,
    pub entropy_bypassed: bool,
    pub stateless_isolated: bool,
}

/// Fast, dependency-free log2(x) for positive finite `x`, accurate to < 2e-5.
fn log2_pos(x: f64) -> f64 {
    let bits = x.to_bits();
    let exp = (((bits >> 52) & 0x7ff) as i32) - 1023;
    let mant = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000);
    let t = (mant - 1.0) / (mant + 1.0);
    let t2 = t * t;
    let ln_m = 2.0 * t * (1.0 + t2 * (1.0 / 3.0 + t2 * (1.0 / 5.0 + t2 * (1.0 / 7.0))));
    f64::from(exp) + ln_m * core::f64::consts::LOG2_E
}

/// Computes empirical Shannon entropy in bits/byte over a single frame.
pub fn shannon_entropy_bits_per_byte(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / n;
            h -= p * log2_pos(p);
        }
    }
    if h < 0.0 { 0.0 } else { h }
}

/// Encodes a single frame using stateless entropy-gated pre-AEAD compression.
pub fn encode_pre_aead_frame(
    raw: &[u8],
    opts: CompressOptions,
) -> Result<(Vec<u8>, CompressStats), VpnError> {
    if raw.len() > MAX_WIRE_PAYLOAD - 3 {
        return Err(VpnError::InvalidLength);
    }
    let entropy = shannon_entropy_bits_per_byte(raw);
    let (codec_id, body, entropy_bypassed) = if !opts.enabled || raw.len() < MIN_COMPRESS_LEN {
        (CODEC_RAW, raw.to_vec(), false)
    } else if entropy >= ENTROPY_BYPASS_THRESHOLD {
        (CODEC_RAW, raw.to_vec(), true)
    } else {
        let lz = encode_lzss(raw);
        if 2 + lz.len() < raw.len() {
            let mut b = Vec::with_capacity(2 + lz.len());
            b.extend_from_slice(&(raw.len() as u16).to_le_bytes());
            b.extend_from_slice(&lz);
            (CODEC_LZSS, b, false)
        } else {
            (CODEC_RAW, raw.to_vec(), false)
        }
    };

    let compressed_len = 1 + body.len();
    let (frame, pad_bytes) = if opts.pad_bucket > 0 {
        let bucket = usize::from(opts.pad_bucket).max(1);
        let unpadded = 3 + body.len();
        let rem = unpadded % bucket;
        let target = if rem == 0 { unpadded } else { unpadded + (bucket - rem) };
        if target > MAX_WIRE_PAYLOAD {
            return Err(VpnError::InvalidLength);
        }
        let mut out = Vec::with_capacity(target);
        out.push(codec_id | MODE_PADDED);
        out.extend_from_slice(&(body.len() as u16).to_le_bytes());
        out.extend_from_slice(&body);
        let pad = target - unpadded;
        out.resize(target, 0u8);
        (out, pad)
    } else {
        let mut out = Vec::with_capacity(compressed_len);
        out.push(codec_id);
        out.extend_from_slice(&body);
        (out, 0usize)
    };

    let stats = CompressStats {
        raw_len: raw.len(),
        compressed_len,
        pre_aead_len: frame.len(),
        pad_bytes,
        codec_id,
        entropy_bits_per_byte: entropy,
        entropy_bypassed,
        stateless_isolated: true,
    };
    Ok((frame, stats))
}

/// Decodes a pre-AEAD frame, verifying bucket padding and length bounds.
pub fn decode_pre_aead_frame(frame: &[u8]) -> Result<Vec<u8>, VpnError> {
    let mode = *frame.first().ok_or(VpnError::InvalidLength)?;
    if (mode & MODE_RESERVED) != 0 {
        return Err(VpnError::InvalidInput);
    }
    let codec = mode & CODEC_MASK;
    let body = if (mode & MODE_PADDED) != 0 {
        if frame.len() < 3 {
            return Err(VpnError::InvalidLength);
        }
        let blen = usize::from(u16::from_le_bytes([frame[1], frame[2]]));
        let end = 3usize.checked_add(blen).ok_or(VpnError::InvalidLength)?;
        if end > frame.len() {
            return Err(VpnError::InvalidLength);
        }
        if frame[end..].iter().any(|&b| b != 0) {
            return Err(VpnError::InvalidInput);
        }
        &frame[3..end]
    } else {
        &frame[1..]
    };

    match codec {
        CODEC_RAW => Ok(body.to_vec()),
        CODEC_LZSS => {
            if body.len() < 2 {
                return Err(VpnError::InvalidLength);
            }
            let raw_len = usize::from(u16::from_le_bytes([body[0], body[1]]));
            decode_lzss(&body[2..], raw_len)
        }
        _ => Err(VpnError::InvalidInput),
    }
}
