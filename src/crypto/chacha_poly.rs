//! Pure-Rust RFC 8439 ChaCha20 + Poly1305 AEAD.

use std::sync::OnceLock;

use crate::VpnError;
pub use crate::poly1305::{ct_eq_16, poly1305_mac};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// Function pointer signature for a runtime-registered ChaCha20 XOR backend.
pub type ChaChaXorFn = fn(&[u8; 32], u32, &[u8; 12], &mut [u8]);

static CHACHA_XOR_BACKEND: OnceLock<ChaChaXorFn> = OnceLock::new();

/// Registers a runtime SIMD ChaCha20 XOR backend (`avx2` / `neon`).
///
/// Returns `true` on first registration, `false` if a backend was already registered.
pub fn register_chacha20_xor_backend(backend: ChaChaXorFn) -> bool {
    CHACHA_XOR_BACKEND.set(backend).is_ok()
}

/// Returns `true` if a custom ChaCha20 XOR backend has been registered.
pub fn has_custom_chacha20_backend() -> bool {
    CHACHA_XOR_BACKEND.get().is_some()
}

const CHACHA_CONST: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn load_u32_le(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline(always)]
pub fn key_to_words(key: &[u8; 32]) -> [u32; 8] {
    [
        load_u32_le(key, 0),
        load_u32_le(key, 4),
        load_u32_le(key, 8),
        load_u32_le(key, 12),
        load_u32_le(key, 16),
        load_u32_le(key, 20),
        load_u32_le(key, 24),
        load_u32_le(key, 28),
    ]
}

#[inline(always)]
pub fn nonce_to_words(nonce: &[u8; 12]) -> [u32; 3] {
    [
        load_u32_le(nonce, 0),
        load_u32_le(nonce, 4),
        load_u32_le(nonce, 8),
    ]
}

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

#[inline(always)]
fn quarter_round_x4(x: &mut [[u32; 4]; 16], a: usize, b: usize, c: usize, d: usize) {
    for lane in 0..4 {
        x[a][lane] = x[a][lane].wrapping_add(x[b][lane]);
        x[d][lane] ^= x[a][lane];
        x[d][lane] = x[d][lane].rotate_left(16);
    }
    for lane in 0..4 {
        x[c][lane] = x[c][lane].wrapping_add(x[d][lane]);
        x[b][lane] ^= x[c][lane];
        x[b][lane] = x[b][lane].rotate_left(12);
    }
    for lane in 0..4 {
        x[a][lane] = x[a][lane].wrapping_add(x[b][lane]);
        x[d][lane] ^= x[a][lane];
        x[d][lane] = x[d][lane].rotate_left(8);
    }
    for lane in 0..4 {
        x[c][lane] = x[c][lane].wrapping_add(x[d][lane]);
        x[b][lane] ^= x[c][lane];
        x[b][lane] = x[b][lane].rotate_left(7);
    }
}

pub fn chacha20_block_words(k: &[u32; 8], counter: u32, n: &[u32; 3]) -> [u32; 16] {
    let init = [
        CHACHA_CONST[0],
        CHACHA_CONST[1],
        CHACHA_CONST[2],
        CHACHA_CONST[3],
        k[0],
        k[1],
        k[2],
        k[3],
        k[4],
        k[5],
        k[6],
        k[7],
        counter,
        n[0],
        n[1],
        n[2],
    ];
    let mut state = init;
    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }
    for i in 0..16 {
        state[i] = state[i].wrapping_add(init[i]);
    }
    state
}

fn chacha20_xor_4blocks(k: &[u32; 8], counter: u32, n: &[u32; 3], chunk256: &mut [u8]) {
    let init = [
        CHACHA_CONST[0],
        CHACHA_CONST[1],
        CHACHA_CONST[2],
        CHACHA_CONST[3],
        k[0],
        k[1],
        k[2],
        k[3],
        k[4],
        k[5],
        k[6],
        k[7],
        counter,
        n[0],
        n[1],
        n[2],
    ];
    let mut x = [
        [init[0]; 4],
        [init[1]; 4],
        [init[2]; 4],
        [init[3]; 4],
        [init[4]; 4],
        [init[5]; 4],
        [init[6]; 4],
        [init[7]; 4],
        [init[8]; 4],
        [init[9]; 4],
        [init[10]; 4],
        [init[11]; 4],
        [
            counter,
            counter.wrapping_add(1),
            counter.wrapping_add(2),
            counter.wrapping_add(3),
        ],
        [init[13]; 4],
        [init[14]; 4],
        [init[15]; 4],
    ];
    for _ in 0..10 {
        quarter_round_x4(&mut x, 0, 4, 8, 12);
        quarter_round_x4(&mut x, 1, 5, 9, 13);
        quarter_round_x4(&mut x, 2, 6, 10, 14);
        quarter_round_x4(&mut x, 3, 7, 11, 15);
        quarter_round_x4(&mut x, 0, 5, 10, 15);
        quarter_round_x4(&mut x, 1, 6, 11, 12);
        quarter_round_x4(&mut x, 2, 7, 8, 13);
        quarter_round_x4(&mut x, 3, 4, 9, 14);
    }
    for i in 0..16 {
        let base = init[i];
        if i == 12 {
            for lane in 0..4 {
                x[12][lane] = x[12][lane].wrapping_add(base.wrapping_add(lane as u32));
            }
        } else {
            for lane in 0..4 {
                x[i][lane] = x[i][lane].wrapping_add(base);
            }
        }
    }
    for (lane, blk64) in chunk256.chunks_exact_mut(64).enumerate() {
        for (dst8, pair) in blk64.chunks_exact_mut(8).zip(x.chunks_exact(2)) {
            let k64 = u64::from(pair[0][lane]) | (u64::from(pair[1][lane]) << 32);
            let v = u64::from_le_bytes([
                dst8[0], dst8[1], dst8[2], dst8[3], dst8[4], dst8[5], dst8[6], dst8[7],
            ]) ^ k64;
            dst8.copy_from_slice(&v.to_le_bytes());
        }
    }
}

#[inline(always)]
fn otk_from_words(k: &[u32; 8], n: &[u32; 3]) -> [u8; 32] {
    let ks = chacha20_block_words(k, 0, n);
    let mut otk = [0u8; 32];
    for (dst, &w) in otk.chunks_exact_mut(4).zip(ks.iter().take(8)) {
        dst.copy_from_slice(&w.to_le_bytes());
    }
    otk
}

fn chacha20_xor_words(k: &[u32; 8], counter: u32, n: &[u32; 3], data: &mut [u8]) {
    let mut ctr = counter;
    let mut chunks256 = data.chunks_exact_mut(256);
    for chunk256 in &mut chunks256 {
        chacha20_xor_4blocks(k, ctr, n, chunk256);
        ctr = ctr.wrapping_add(4);
    }
    let mut chunks64 = chunks256.into_remainder().chunks_exact_mut(64);
    for chunk64 in &mut chunks64 {
        let ks = chacha20_block_words(k, ctr, n);
        for (dst8, pair) in chunk64.chunks_exact_mut(8).zip(ks.chunks_exact(2)) {
            let k64 = u64::from(pair[0]) | (u64::from(pair[1]) << 32);
            let v = u64::from_le_bytes([
                dst8[0], dst8[1], dst8[2], dst8[3], dst8[4], dst8[5], dst8[6], dst8[7],
            ]) ^ k64;
            dst8.copy_from_slice(&v.to_le_bytes());
        }
        ctr = ctr.wrapping_add(1);
    }
    let rem = chunks64.into_remainder();
    if !rem.is_empty() {
        let ks = chacha20_block_words(k, ctr, n);
        let mut ks_idx = 0usize;
        let mut rem8 = rem.chunks_exact_mut(8);
        for dst8 in &mut rem8 {
            let k64 = u64::from(ks[ks_idx]) | (u64::from(ks[ks_idx + 1]) << 32);
            let v = u64::from_le_bytes([
                dst8[0], dst8[1], dst8[2], dst8[3], dst8[4], dst8[5], dst8[6], dst8[7],
            ]) ^ k64;
            dst8.copy_from_slice(&v.to_le_bytes());
            ks_idx += 2;
        }
        let tail = rem8.into_remainder();
        if !tail.is_empty() {
            let mut tail_bytes = [0u8; 8];
            let w0 = ks[ks_idx].to_le_bytes();
            let w1 = ks[ks_idx + 1].to_le_bytes();
            tail_bytes[0..4].copy_from_slice(&w0);
            tail_bytes[4..8].copy_from_slice(&w1);
            for (dst, &kb) in tail.iter_mut().zip(tail_bytes.iter()) {
                *dst ^= kb;
            }
        }
    }
}

/// Computes a single 64-byte RFC 8439 ChaCha20 keystream block.
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let k = key_to_words(key);
    let n = nonce_to_words(nonce);
    let ks = chacha20_block_words(&k, counter, &n);
    let mut out = [0u8; 64];
    for (dst, &w) in out.chunks_exact_mut(4).zip(ks.iter()) {
        dst.copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Pure-safe 4-block scalar ChaCha20 XOR over `data` starting at `counter`.
pub fn chacha20_xor_scalar(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let k = key_to_words(key);
    let n = nonce_to_words(nonce);
    chacha20_xor_words(&k, counter, &n, data);
}

/// XORs `data` in place with the ChaCha20 keystream starting at `counter`,
/// dispatching to a registered SIMD backend when present.
pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    if let Some(f) = CHACHA_XOR_BACKEND.get() {
        f(key, counter, nonce, data);
    } else {
        chacha20_xor_scalar(key, counter, nonce, data);
    }
}

#[inline(always)]
fn xor_aead_payload(
    k: &[u32; 8],
    n: &[u32; 3],
    key: &[u8; 32],
    nonce: &[u8; 12],
    data: &mut [u8],
) {
    if let Some(f) = CHACHA_XOR_BACKEND.get() {
        f(key, 1, nonce, data);
    } else {
        chacha20_xor_words(k, 1, n, data);
    }
}

/// Encrypts `buf` in place with RFC 8439 ChaCha20-Poly1305 AEAD and returns the 16-byte tag.
pub fn chacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    let k = key_to_words(key);
    let n = nonce_to_words(nonce);
    let otk = otk_from_words(&k, &n);
    xor_aead_payload(&k, &n, key, nonce, buf);
    poly1305_mac(&otk, aad, buf)
}

/// Encrypts `plaintext` with RFC 8439 ChaCha20-Poly1305 AEAD.
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut ct = plaintext.to_vec();
    let tag = chacha20_poly1305_seal_in_place(key, nonce, aad, &mut ct);
    (ct, tag)
}

/// Verifies `tag` in constant time and decrypts `ciphertext` into `out` without
/// allocating when `out` already has sufficient capacity. Clears `out` on failure.
pub fn chacha20_poly1305_open_into(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    out: &mut Vec<u8>,
) -> Result<(), VpnError> {
    let k = key_to_words(key);
    let n = nonce_to_words(nonce);
    let otk = otk_from_words(&k, &n);
    let expected = poly1305_mac(&otk, aad, ciphertext);
    if !ct_eq_16(&expected, tag) {
        out.clear();
        return Err(VpnError::AuthFailed);
    }
    out.clear();
    out.extend_from_slice(ciphertext);
    xor_aead_payload(&k, &n, key, nonce, out);
    Ok(())
}

/// Verifies `tag` in constant time and decrypts `ciphertext`.
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, VpnError> {
    let mut pt = Vec::new();
    chacha20_poly1305_open_into(key, nonce, aad, ciphertext, tag, &mut pt)?;
    Ok(pt)
}
