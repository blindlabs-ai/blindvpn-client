//! Branchless ASCII case normalization, FNV-1a hashing, and tracker blocklist matching.

use super::consts::{ALLOWLIST_DOMAIN_HASHES, FNV1A64_OFFSET_BASIS, FNV1A64_PRIME, TRACKER_DOMAIN_HASHES};

/// Branchless ASCII uppercase (`A..=Z`) to lowercase (`a..=z`) conversion.
#[inline(always)]
pub const fn lower_ascii_byte(b: u8) -> u8 {
    let d = b.wrapping_sub(b'A') as i16;
    let is_upper = (((d - 26) >> 15) & 1) as u8;
    b | (is_upper << 5)
}

/// Branchless 64-bit FNV-1a hash over ASCII bytes normalized to lowercase.
pub fn fnv1a64_lower(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A64_OFFSET_BASIS;
    let mut idx = 0usize;
    let len = bytes.len();
    while idx < len {
        let b = bytes.get(idx).copied().unwrap_or(0);
        let lower = lower_ascii_byte(b);
        hash ^= u64::from(lower);
        hash = hash.wrapping_mul(FNV1A64_PRIME);
        idx += 1;
    }
    hash
}

/// Check whether `domain` (exact match or any parent suffix) is in `TRACKER_DOMAIN_HASHES`,
/// after checking exact full-domain membership in `ALLOWLIST_DOMAIN_HASHES`.
///
/// Strips an optional single trailing `.` and normalizes ASCII case branchlessly (`0` heap allocs).
pub fn is_tracker_domain(domain: &[u8]) -> bool {
    let mut trimmed = domain;
    if let Some(&last) = trimmed.last() {
        if last == b'.' {
            let end = trimmed.len().saturating_sub(1);
            trimmed = trimmed.get(..end).unwrap_or(&[]);
        }
    }
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.first().copied() == Some(b'.') {
        return false;
    }

    let full_hash = fnv1a64_lower(trimmed);
    if ALLOWLIST_DOMAIN_HASHES.binary_search(&full_hash).is_ok() {
        return false;
    }
    if TRACKER_DOMAIN_HASHES.binary_search(&full_hash).is_ok() {
        return true;
    }

    let len = trimmed.len();
    let mut idx = 0usize;
    while idx < len {
        let b = trimmed.get(idx).copied().unwrap_or(0);
        if b == b'.' {
            let suffix_start = idx + 1;
            if suffix_start < len {
                let suffix = trimmed.get(suffix_start..).unwrap_or(&[]);
                let suffix_hash = fnv1a64_lower(suffix);
                if TRACKER_DOMAIN_HASHES.binary_search(&suffix_hash).is_ok() {
                    return true;
                }
            }
        }
        idx += 1;
    }
    false
}
