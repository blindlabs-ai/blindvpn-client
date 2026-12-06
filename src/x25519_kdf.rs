//! Pure-Rust RFC 7748 X25519 Montgomery ladder + `KeyPair` + handshake re-exports.

pub use crate::handshake::{
    BlindPassToken, HandshakeInitMsg, HandshakeInitiator, HandshakeRespMsg, HandshakeResponder,
    SessionKeys,
};

pub const X25519_BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

const M51: u64 = (1u64 << 51) - 1;
const FE_A24: [u64; 5] = [121_665, 0, 0, 0, 0];

fn fe_reduce(mut a: [u64; 5]) -> [u64; 5] {
    let mut c = a[0] >> 51;
    a[0] &= M51;
    a[1] = a[1].wrapping_add(c);
    c = a[1] >> 51;
    a[1] &= M51;
    a[2] = a[2].wrapping_add(c);
    c = a[2] >> 51;
    a[2] &= M51;
    a[3] = a[3].wrapping_add(c);
    c = a[3] >> 51;
    a[3] &= M51;
    a[4] = a[4].wrapping_add(c);
    c = a[4] >> 51;
    a[4] &= M51;
    a[0] = a[0].wrapping_add(c.wrapping_mul(19));
    let c0 = a[0] >> 51;
    a[0] &= M51;
    a[1] = a[1].wrapping_add(c0);
    a
}

fn fe_add(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    fe_reduce([
        a[0].wrapping_add(b[0]),
        a[1].wrapping_add(b[1]),
        a[2].wrapping_add(b[2]),
        a[3].wrapping_add(b[3]),
        a[4].wrapping_add(b[4]),
    ])
}

fn fe_sub(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    const P4_0: u64 = 0x001f_ffff_ffff_ffb4;
    const P4_N: u64 = 0x001f_ffff_ffff_fffc;
    fe_reduce([
        a[0] + P4_0 - b[0],
        a[1] + P4_N - b[1],
        a[2] + P4_N - b[2],
        a[3] + P4_N - b[3],
        a[4] + P4_N - b[4],
    ])
}

fn fe_mul(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    let (a0, a1, a2, a3, a4) = (
        u128::from(a[0]),
        u128::from(a[1]),
        u128::from(a[2]),
        u128::from(a[3]),
        u128::from(a[4]),
    );
    let (b0, b1, b2, b3, b4) = (
        u128::from(b[0]),
        u128::from(b[1]),
        u128::from(b[2]),
        u128::from(b[3]),
        u128::from(b[4]),
    );
    let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);

    let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mut c = t0 >> 51;
    let mut r0 = (t0 as u64) & M51;
    t1 += c;
    c = t1 >> 51;
    let mut r1 = (t1 as u64) & M51;
    t2 += c;
    c = t2 >> 51;
    let r2 = (t2 as u64) & M51;
    t3 += c;
    c = t3 >> 51;
    let r3 = (t3 as u64) & M51;
    t4 += c;
    c = t4 >> 51;
    let r4 = (t4 as u64) & M51;
    r0 += (c as u64) * 19;
    let c0 = r0 >> 51;
    r0 &= M51;
    r1 += c0;
    [r0, r1, r2, r3, r4]
}

fn fe_inv(z: &[u64; 5]) -> [u64; 5] {
    let mut res = [1u64, 0, 0, 0, 0];
    for i in (0..255).rev() {
        res = fe_mul(&res, &res);
        let bit = i >= 5 || ((0b01011u8 >> i) & 1) == 1;
        if bit {
            res = fe_mul(&res, z);
        }
    }
    res
}

fn fe_cswap(a: &mut [u64; 5], b: &mut [u64; 5], swap: u64) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for i in 0..5 {
        let diff = mask & (a[i] ^ b[i]);
        a[i] ^= diff;
        b[i] ^= diff;
    }
}

fn fe_from_bytes(raw: &[u8; 32]) -> [u64; 5] {
    let mut b = *raw;
    b[31] &= 0x7f;
    let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
    let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);
    [
        w0 & M51,
        ((w0 >> 51) | (w1 << 13)) & M51,
        ((w1 >> 38) | (w2 << 26)) & M51,
        ((w2 >> 25) | (w3 << 39)) & M51,
        (w3 >> 12) & M51,
    ]
}

fn fe_to_bytes(raw: &[u64; 5]) -> [u8; 32] {
    let mut a = fe_reduce(fe_reduce(*raw));
    let mut q = (a[0] + 19) >> 51;
    q = (a[1] + q) >> 51;
    q = (a[2] + q) >> 51;
    q = (a[3] + q) >> 51;
    q = (a[4] + q) >> 51;
    a[0] += 19 * q;
    let mut c = a[0] >> 51;
    a[0] &= M51;
    a[1] += c;
    c = a[1] >> 51;
    a[1] &= M51;
    a[2] += c;
    c = a[2] >> 51;
    a[2] &= M51;
    a[3] += c;
    c = a[3] >> 51;
    a[3] &= M51;
    a[4] = (a[4] + c) & M51;

    let w0 = a[0] | (a[1] << 51);
    let w1 = (a[1] >> 13) | (a[2] << 38);
    let w2 = (a[2] >> 26) | (a[3] << 25);
    let w3 = (a[3] >> 39) | (a[4] << 12);
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
    out
}

/// Computes RFC 7748 X25519 scalar multiplication `scalar * point`.
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = fe_from_bytes(point);
    let mut x2 = [1u64, 0, 0, 0, 0];
    let mut z2 = [0u64; 5];
    let mut x3 = x1;
    let mut z3 = [1u64, 0, 0, 0, 0];
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let kt = u64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= kt;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = kt;

        let a = fe_add(&x2, &z2);
        let aa = fe_mul(&a, &a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_mul(&b, &b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        let t1 = fe_add(&da, &cb);
        x3 = fe_mul(&t1, &t1);
        let t2 = fe_sub(&da, &cb);
        z3 = fe_mul(&x1, &fe_mul(&t2, &t2));
        x2 = fe_mul(&aa, &bb);
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&FE_A24, &e)));
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);
    fe_to_bytes(&fe_mul(&x2, &fe_inv(&z2)))
}

/// Computes `x25519(scalar, X25519_BASEPOINT)`.
pub fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    x25519(scalar, &X25519_BASEPOINT)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPair {
    pub secret: [u8; 32],
    pub public: [u8; 32],
}

impl KeyPair {
    pub fn from_secret(secret: [u8; 32]) -> Self {
        let public = x25519_basepoint(&secret);
        Self { secret, public }
    }
}
