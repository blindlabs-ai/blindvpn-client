//! Stateless per-frame LZSS block codec (`WINDOW = 4096`, `MAX_CHAIN = 8`).
//!
//! Zero cross-packet state is retained between calls. All bounds are checked
//! without `unsafe` or unchecked indexing.

use crate::wire_packet::MAX_WIRE_PAYLOAD;
use crate::VpnError;

const WINDOW: usize = 4096;
const HASH_SIZE: usize = 2048;
const MAX_CHAIN: usize = 8;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 265;
const NONE: u32 = u32::MAX;

fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
    let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
    ((v.wrapping_mul(0x1e35_a7bd)) >> 21) as usize & (HASH_SIZE - 1)
}

fn flush_lits(out: &mut Vec<u8>, lits: &mut Vec<u8>) {
    if !lits.is_empty() {
        out.push((lits.len() - 1) as u8);
        out.extend_from_slice(lits);
        lits.clear();
    }
}

pub(crate) fn encode_lzss(raw: &[u8]) -> Vec<u8> {
    let mut head = vec![NONE; HASH_SIZE];
    let mut prev = vec![NONE; WINDOW];
    let mut out = Vec::with_capacity(raw.len());
    let mut lits = Vec::with_capacity(128);
    let n = raw.len();
    let mut pos = 0usize;

    while pos < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + MIN_MATCH <= n {
            let h = hash3(raw[pos], raw[pos + 1], raw[pos + 2]);
            let mut cand = head[h];
            let mut steps = 0usize;
            let max_len = if n - pos > MAX_MATCH { MAX_MATCH } else { n - pos };
            while cand != NONE && steps < MAX_CHAIN {
                let c = cand as usize;
                if c >= pos || pos - c > WINDOW {
                    break;
                }
                let mut mlen = 0usize;
                while mlen < max_len && raw[c + mlen] == raw[pos + mlen] {
                    mlen += 1;
                }
                if mlen > best_len {
                    best_len = mlen;
                    best_dist = pos - c;
                    if best_len == max_len {
                        break;
                    }
                }
                let next = prev[c & (WINDOW - 1)];
                if next >= cand {
                    break;
                }
                cand = next;
                steps += 1;
            }
            prev[pos & (WINDOW - 1)] = head[h];
            head[h] = pos as u32;
        }

        if best_len >= MIN_MATCH {
            flush_lits(&mut out, &mut lits);
            let d = best_dist - 1;
            let hi = ((d >> 8) & 0x0f) as u8;
            let lo = (d & 0xff) as u8;
            if best_len < 10 {
                let lc = (best_len - 3) as u8;
                out.push(0x80 | (lc << 4) | hi);
                out.push(lo);
            } else {
                out.push(0x80 | (7u8 << 4) | hi);
                out.push(lo);
                out.push((best_len - 10) as u8);
            }
            let end = pos + best_len;
            let mut p = pos + 1;
            while p < end && p + MIN_MATCH <= n {
                let h = hash3(raw[p], raw[p + 1], raw[p + 2]);
                prev[p & (WINDOW - 1)] = head[h];
                head[h] = p as u32;
                p += 1;
            }
            pos = end;
        } else {
            lits.push(raw[pos]);
            if lits.len() == 128 {
                flush_lits(&mut out, &mut lits);
            }
            pos += 1;
        }
    }
    flush_lits(&mut out, &mut lits);
    out
}

pub(crate) fn decode_lzss(src: &[u8], raw_len: usize) -> Result<Vec<u8>, VpnError> {
    if raw_len > MAX_WIRE_PAYLOAD {
        return Err(VpnError::InvalidLength);
    }
    let init_cap = {
        let bound = src.len().saturating_mul(8);
        if raw_len < bound { raw_len } else { bound }
    };
    let mut out = Vec::with_capacity(init_cap);
    let mut idx = 0usize;
    while idx < src.len() {
        let tag = *src.get(idx).ok_or(VpnError::InvalidLength)?;
        idx += 1;
        if tag < 0x80 {
            let lit_len = usize::from(tag) + 1;
            let end = idx.checked_add(lit_len).ok_or(VpnError::InvalidLength)?;
            let slice = src.get(idx..end).ok_or(VpnError::InvalidLength)?;
            if out.len() + lit_len > raw_len {
                return Err(VpnError::InvalidLength);
            }
            out.extend_from_slice(slice);
            idx = end;
        } else {
            let lo = *src.get(idx).ok_or(VpnError::InvalidLength)?;
            idx += 1;
            let hi = usize::from(tag & 0x0f);
            let dist = ((hi << 8) | usize::from(lo)) + 1;
            let lc = (tag >> 4) & 0x07;
            let mlen = if lc < 7 {
                usize::from(lc) + 3
            } else {
                let ext = *src.get(idx).ok_or(VpnError::InvalidLength)?;
                idx += 1;
                10 + usize::from(ext)
            };
            if dist > out.len() || out.len() + mlen > raw_len {
                return Err(VpnError::InvalidLength);
            }
            for _ in 0..mlen {
                let src_i = out.len() - dist;
                let b = *out.get(src_i).ok_or(VpnError::InvalidLength)?;
                out.push(b);
            }
        }
    }
    if out.len() != raw_len {
        return Err(VpnError::InvalidLength);
    }
    Ok(out)
}
