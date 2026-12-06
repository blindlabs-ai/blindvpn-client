//! Pure-Rust FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256.

use crate::VpnError;
pub use crate::handshake::BlindPassToken;

const K256: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

const H0: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
    0x5be0_cd19,
];

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().enumerate().take(16) {
        let base = i * 4;
        *word = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
    let (mut e, mut f, mut g, mut h) = (state[4], state[5], state[6], state[7]);
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K256[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    let delta = [a, b, c, d, e, f, g, h];
    for i in 0..8 {
        state[i] = state[i].wrapping_add(delta[i]);
    }
}

/// Computes SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = H0;
    let mut off = 0usize;
    while off + 64 <= data.len() {
        let mut blk = [0u8; 64];
        for (i, dst) in blk.iter_mut().enumerate() {
            *dst = data.get(off + i).copied().unwrap_or(0);
        }
        compress(&mut state, &blk);
        off += 64;
    }
    let mut tail = [0u8; 128];
    let rem = data.len() - off;
    for (i, dst) in tail.iter_mut().enumerate().take(rem) {
        *dst = data.get(off + i).copied().unwrap_or(0);
    }
    tail[rem] = 0x80;
    let total_len = if rem + 1 + 8 <= 64 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8).to_be_bytes();
    for i in 0..8 {
        tail[total_len - 8 + i] = bit_len[i];
    }
    let mut b1 = [0u8; 64];
    b1.copy_from_slice(&tail[0..64]);
    compress(&mut state, &b1);
    if total_len == 128 {
        let mut b2 = [0u8; 64];
        b2.copy_from_slice(&tail[64..128]);
        compress(&mut state, &b2);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        let w = state[i].to_be_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

/// Computes HMAC-SHA256(key, data).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[0..32].copy_from_slice(&sha256(key));
    } else {
        for (i, &b) in key.iter().enumerate() {
            k_block[i] = b;
        }
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);
    let mut outer = [0u8; 96];
    for i in 0..64 {
        outer[i] = k_block[i] ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// RFC 5869 HKDF-Extract using SHA-256.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero = [0u8; 32];
    let used_salt = if salt.is_empty() { &zero[..] } else { salt };
    hmac_sha256(used_salt, ikm)
}

/// RFC 5869 HKDF-Expand using SHA-256.
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out_len: usize) -> Result<Vec<u8>, VpnError> {
    if out_len > 255 * 32 {
        return Err(VpnError::InvalidLength);
    }
    let mut okm = Vec::with_capacity(out_len);
    let mut prev = [0u8; 32];
    let mut has_prev = false;
    let mut ctr = 1u8;
    while okm.len() < out_len {
        let mut msg = Vec::with_capacity(32 + info.len() + 1);
        if has_prev {
            msg.extend_from_slice(&prev);
        }
        msg.extend_from_slice(info);
        msg.push(ctr);
        prev = hmac_sha256(prk, &msg);
        has_prev = true;
        let need = out_len - okm.len();
        let take = if need < 32 { need } else { 32 };
        if let Some(slice) = prev.get(0..take) {
            okm.extend_from_slice(slice);
        }
        ctr = ctr.wrapping_add(1);
    }
    Ok(okm)
}

/// Single-block 32-byte HKDF-Expand helper.
pub fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(info.len() + 1);
    msg.extend_from_slice(info);
    msg.push(1u8);
    hmac_sha256(prk, &msg)
}

/// Constant-time 32-byte equality check.
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
