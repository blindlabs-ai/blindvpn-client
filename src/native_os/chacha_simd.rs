//! Constant-time `aarch64` NEON & `x86_64` AVX2 multi-block ChaCha20 XOR fast path.
//!
//! Pure Rust `core::arch`, zero external crates, zero secret-dependent branches
//! or table lookups. Kept outside `src/lib.rs` so `blindvpn` library code
//! remains `#![forbid(unsafe_code)]`.

#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_loadu_si256, _mm256_permute2x128_si256, _mm256_set1_epi32,
    _mm256_setr_epi32, _mm256_setr_epi8, _mm256_shuffle_epi8, _mm256_slli_epi32,
    _mm256_srli_epi32, _mm256_storeu_si256, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
    _mm256_unpacklo_epi32, _mm256_unpacklo_epi64, _mm256_xor_si256,
};

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
use core::arch::aarch64::{
    uint32x4_t, uint8x16_t, vaddq_u32, vdupq_n_u32, veorq_u32, veorq_u8, vld1q_u32, vld1q_u8,
    vreinterpretq_u16_u32, vreinterpretq_u32_u16, vreinterpretq_u64_u32, vreinterpretq_u8_u64,
    vrev32q_u16, vshlq_n_u32, vsriq_n_u32, vst1q_u8, vzip1q_u32, vzip1q_u64, vzip2q_u32,
    vzip2q_u64,
};

const CHACHA_CONST: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Returns the active runtime SIMD backend identifier (`"avx2"`, `"neon"`, or `"scalar"`).
pub fn simd_backend_name() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            return "avx2";
        }
        return "scalar";
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        return "neon";
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )))]
    {
        "scalar"
    }
}

#[inline(always)]
fn load_u32_le(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline(always)]
fn key_to_words(key: &[u8; 32]) -> [u32; 8] {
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
fn nonce_to_words(nonce: &[u8; 12]) -> [u32; 3] {
    [
        load_u32_le(nonce, 0),
        load_u32_le(nonce, 4),
        load_u32_le(nonce, 8),
    ]
}

#[inline(always)]
fn quarter_round_scalar(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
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

#[inline]
fn chacha20_block_words(k: &[u32; 8], counter: u32, n: &[u32; 3]) -> [u32; 16] {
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
        quarter_round_scalar(&mut state, 0, 4, 8, 12);
        quarter_round_scalar(&mut state, 1, 5, 9, 13);
        quarter_round_scalar(&mut state, 2, 6, 10, 14);
        quarter_round_scalar(&mut state, 3, 7, 11, 15);
        quarter_round_scalar(&mut state, 0, 5, 10, 15);
        quarter_round_scalar(&mut state, 1, 6, 11, 12);
        quarter_round_scalar(&mut state, 2, 7, 8, 13);
        quarter_round_scalar(&mut state, 3, 4, 9, 14);
    }
    for i in 0..16 {
        state[i] = state[i].wrapping_add(init[i]);
    }
    state
}

fn chacha20_xor_scalar(k: &[u32; 8], mut ctr: u32, n: &[u32; 3], data: &mut [u8]) {
    let mut chunks64 = data.chunks_exact_mut(64);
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
        let mut ks_bytes = [0u8; 64];
        for (dst4, &w) in ks_bytes.chunks_exact_mut(4).zip(ks.iter()) {
            dst4.copy_from_slice(&w.to_le_bytes());
        }
        for (dst, &kb) in rem.iter_mut().zip(ks_bytes.iter()) {
            *dst ^= kb;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn quarter_round_avx2(
    x: &mut [__m256i; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    rot16: __m256i,
    rot8: __m256i,
) {
    x[a] = _mm256_add_epi32(x[a], x[b]);
    x[d] = _mm256_shuffle_epi8(_mm256_xor_si256(x[d], x[a]), rot16);

    x[c] = _mm256_add_epi32(x[c], x[d]);
    let t12 = _mm256_xor_si256(x[b], x[c]);
    x[b] = _mm256_xor_si256(
        _mm256_slli_epi32::<12>(t12),
        _mm256_srli_epi32::<20>(t12),
    );

    x[a] = _mm256_add_epi32(x[a], x[b]);
    x[d] = _mm256_shuffle_epi8(_mm256_xor_si256(x[d], x[a]), rot8);

    x[c] = _mm256_add_epi32(x[c], x[d]);
    let t7 = _mm256_xor_si256(x[b], x[c]);
    x[b] = _mm256_xor_si256(
        _mm256_slli_epi32::<7>(t7),
        _mm256_srli_epi32::<25>(t7),
    );
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn transpose4x4_avx2(w0: __m256i, w1: __m256i, w2: __m256i, w3: __m256i) -> [__m256i; 4] {
    let t0 = _mm256_unpacklo_epi32(w0, w1);
    let t1 = _mm256_unpackhi_epi32(w0, w1);
    let t2 = _mm256_unpacklo_epi32(w2, w3);
    let t3 = _mm256_unpackhi_epi32(w2, w3);
    [
        _mm256_unpacklo_epi64(t0, t2),
        _mm256_unpackhi_epi64(t0, t2),
        _mm256_unpacklo_epi64(t1, t3),
        _mm256_unpackhi_epi64(t1, t3),
    ]
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn xor_256bit(ptr: *mut u8, ks: __m256i) {
    let p = ptr as *mut __m256i;
    let plain = _mm256_loadu_si256(p);
    _mm256_storeu_si256(p, _mm256_xor_si256(plain, ks));
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn chacha20_xor_avx2(k: &[u32; 8], mut ctr: u32, n: &[u32; 3], data: &mut [u8]) {
    let rot16 = _mm256_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9,
        14, 15, 12, 13,
    );
    let rot8 = _mm256_setr_epi8(
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10,
        15, 12, 13, 14,
    );
    let base = [
        _mm256_set1_epi32(CHACHA_CONST[0] as i32),
        _mm256_set1_epi32(CHACHA_CONST[1] as i32),
        _mm256_set1_epi32(CHACHA_CONST[2] as i32),
        _mm256_set1_epi32(CHACHA_CONST[3] as i32),
        _mm256_set1_epi32(k[0] as i32),
        _mm256_set1_epi32(k[1] as i32),
        _mm256_set1_epi32(k[2] as i32),
        _mm256_set1_epi32(k[3] as i32),
        _mm256_set1_epi32(k[4] as i32),
        _mm256_set1_epi32(k[5] as i32),
        _mm256_set1_epi32(k[6] as i32),
        _mm256_set1_epi32(k[7] as i32),
        _mm256_set1_epi32(0),
        _mm256_set1_epi32(n[0] as i32),
        _mm256_set1_epi32(n[1] as i32),
        _mm256_set1_epi32(n[2] as i32),
    ];

    let mut chunks512 = data.chunks_exact_mut(512);
    for chunk512 in &mut chunks512 {
        let ctr_vec = _mm256_setr_epi32(
            ctr as i32,
            ctr.wrapping_add(1) as i32,
            ctr.wrapping_add(2) as i32,
            ctr.wrapping_add(3) as i32,
            ctr.wrapping_add(4) as i32,
            ctr.wrapping_add(5) as i32,
            ctr.wrapping_add(6) as i32,
            ctr.wrapping_add(7) as i32,
        );
        let mut x = base;
        x[12] = ctr_vec;

        for _ in 0..10 {
            quarter_round_avx2(&mut x, 0, 4, 8, 12, rot16, rot8);
            quarter_round_avx2(&mut x, 1, 5, 9, 13, rot16, rot8);
            quarter_round_avx2(&mut x, 2, 6, 10, 14, rot16, rot8);
            quarter_round_avx2(&mut x, 3, 7, 11, 15, rot16, rot8);
            quarter_round_avx2(&mut x, 0, 5, 10, 15, rot16, rot8);
            quarter_round_avx2(&mut x, 1, 6, 11, 12, rot16, rot8);
            quarter_round_avx2(&mut x, 2, 7, 8, 13, rot16, rot8);
            quarter_round_avx2(&mut x, 3, 4, 9, 14, rot16, rot8);
        }

        for i in 0..12 {
            x[i] = _mm256_add_epi32(x[i], base[i]);
        }
        x[12] = _mm256_add_epi32(x[12], ctr_vec);
        for i in 13..16 {
            x[i] = _mm256_add_epi32(x[i], base[i]);
        }

        let q0 = transpose4x4_avx2(x[0], x[1], x[2], x[3]);
        let q1 = transpose4x4_avx2(x[4], x[5], x[6], x[7]);
        let q2 = transpose4x4_avx2(x[8], x[9], x[10], x[11]);
        let q3 = transpose4x4_avx2(x[12], x[13], x[14], x[15]);

        let ptr = chunk512.as_mut_ptr();
        for i in 0..4 {
            let b_lo = _mm256_permute2x128_si256::<0x20>(q0[i], q1[i]);
            let b_hi = _mm256_permute2x128_si256::<0x20>(q2[i], q3[i]);
            xor_256bit(ptr.add(i * 64), b_lo);
            xor_256bit(ptr.add(i * 64 + 32), b_hi);

            let b4_lo = _mm256_permute2x128_si256::<0x31>(q0[i], q1[i]);
            let b4_hi = _mm256_permute2x128_si256::<0x31>(q2[i], q3[i]);
            xor_256bit(ptr.add((i + 4) * 64), b4_lo);
            xor_256bit(ptr.add((i + 4) * 64 + 32), b4_hi);
        }

        ctr = ctr.wrapping_add(8);
    }

    let rem = chunks512.into_remainder();
    if !rem.is_empty() {
        chacha20_xor_scalar(k, ctr, n, rem);
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn quarter_round_neon(x: &mut [uint32x4_t; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = vaddq_u32(x[a], x[b]);
    x[d] = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(veorq_u32(x[d], x[a]))));

    x[c] = vaddq_u32(x[c], x[d]);
    let t12 = veorq_u32(x[b], x[c]);
    x[b] = vsriq_n_u32::<20>(vshlq_n_u32::<12>(t12), t12);

    x[a] = vaddq_u32(x[a], x[b]);
    let t8 = veorq_u32(x[d], x[a]);
    x[d] = vsriq_n_u32::<24>(vshlq_n_u32::<8>(t8), t8);

    x[c] = vaddq_u32(x[c], x[d]);
    let t7 = veorq_u32(x[b], x[c]);
    x[b] = vsriq_n_u32::<25>(vshlq_n_u32::<7>(t7), t7);
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn transpose4x4_neon(
    w0: uint32x4_t,
    w1: uint32x4_t,
    w2: uint32x4_t,
    w3: uint32x4_t,
) -> [uint8x16_t; 4] {
    let t0 = vreinterpretq_u64_u32(vzip1q_u32(w0, w1));
    let t1 = vreinterpretq_u64_u32(vzip2q_u32(w0, w1));
    let t2 = vreinterpretq_u64_u32(vzip1q_u32(w2, w3));
    let t3 = vreinterpretq_u64_u32(vzip2q_u32(w2, w3));
    [
        vreinterpretq_u8_u64(vzip1q_u64(t0, t2)),
        vreinterpretq_u8_u64(vzip2q_u64(t0, t2)),
        vreinterpretq_u8_u64(vzip1q_u64(t1, t3)),
        vreinterpretq_u8_u64(vzip2q_u64(t1, t3)),
    ]
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn xor_128bit_neon(ptr: *mut u8, ks: uint8x16_t) {
    let plain = vld1q_u8(ptr);
    vst1q_u8(ptr, veorq_u8(plain, ks));
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn chacha20_xor_neon(k: &[u32; 8], mut ctr: u32, n: &[u32; 3], data: &mut [u8]) {
    let base = [
        vdupq_n_u32(CHACHA_CONST[0]),
        vdupq_n_u32(CHACHA_CONST[1]),
        vdupq_n_u32(CHACHA_CONST[2]),
        vdupq_n_u32(CHACHA_CONST[3]),
        vdupq_n_u32(k[0]),
        vdupq_n_u32(k[1]),
        vdupq_n_u32(k[2]),
        vdupq_n_u32(k[3]),
        vdupq_n_u32(k[4]),
        vdupq_n_u32(k[5]),
        vdupq_n_u32(k[6]),
        vdupq_n_u32(k[7]),
        vdupq_n_u32(0),
        vdupq_n_u32(n[0]),
        vdupq_n_u32(n[1]),
        vdupq_n_u32(n[2]),
    ];

    let mut chunks256 = data.chunks_exact_mut(256);
    for chunk256 in &mut chunks256 {
        let ctr_arr = [
            ctr,
            ctr.wrapping_add(1),
            ctr.wrapping_add(2),
            ctr.wrapping_add(3),
        ];
        let ctr_vec = vld1q_u32(ctr_arr.as_ptr());
        let mut x = base;
        x[12] = ctr_vec;

        for _ in 0..10 {
            quarter_round_neon(&mut x, 0, 4, 8, 12);
            quarter_round_neon(&mut x, 1, 5, 9, 13);
            quarter_round_neon(&mut x, 2, 6, 10, 14);
            quarter_round_neon(&mut x, 3, 7, 11, 15);
            quarter_round_neon(&mut x, 0, 5, 10, 15);
            quarter_round_neon(&mut x, 1, 6, 11, 12);
            quarter_round_neon(&mut x, 2, 7, 8, 13);
            quarter_round_neon(&mut x, 3, 4, 9, 14);
        }

        for i in 0..12 {
            x[i] = vaddq_u32(x[i], base[i]);
        }
        x[12] = vaddq_u32(x[12], ctr_vec);
        for i in 13..16 {
            x[i] = vaddq_u32(x[i], base[i]);
        }

        let q0 = transpose4x4_neon(x[0], x[1], x[2], x[3]);
        let q1 = transpose4x4_neon(x[4], x[5], x[6], x[7]);
        let q2 = transpose4x4_neon(x[8], x[9], x[10], x[11]);
        let q3 = transpose4x4_neon(x[12], x[13], x[14], x[15]);

        let ptr = chunk256.as_mut_ptr();
        for i in 0..4 {
            let off = i * 64;
            xor_128bit_neon(ptr.add(off), q0[i]);
            xor_128bit_neon(ptr.add(off + 16), q1[i]);
            xor_128bit_neon(ptr.add(off + 32), q2[i]);
            xor_128bit_neon(ptr.add(off + 48), q3[i]);
        }

        ctr = ctr.wrapping_add(4);
    }

    let rem = chunks256.into_remainder();
    if !rem.is_empty() {
        chacha20_xor_scalar(k, ctr, n, rem);
    }
}

/// Constant-time RFC 8439 ChaCha20 XOR using AVX2 (8 blocks), NEON (4 blocks), or scalar fallback.
pub fn chacha20_xor_simd(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let k = key_to_words(key);
    let n = nonce_to_words(nonce);

    #[cfg(target_arch = "x86_64")]
    {
        if data.len() >= 512 && std::is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime CPUID check above verified AVX2 support.
            unsafe {
                chacha20_xor_avx2(&k, counter, &n, data);
            }
            return;
        }
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if data.len() >= 256 {
            // SAFETY: Little-endian AArch64 baseline guarantees NEON availability.
            unsafe {
                chacha20_xor_neon(&k, counter, &n, data);
            }
            return;
        }
    }

    chacha20_xor_scalar(&k, counter, &n, data);
}
