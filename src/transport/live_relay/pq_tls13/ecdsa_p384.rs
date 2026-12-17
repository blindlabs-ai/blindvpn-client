//! Pure-Rust, zero-dependency SHA-384 and ECDSA P-384 (`secp384r1`) verifier
//! for TLS 1.3 `CertificateVerify` (`0x0503`) and X.509 certificate chains.

const SHA384_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h: [u64; 8] = [
        0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
        0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
    ];
    let bit_len = (data.len() as u128) * 8;
    let mut padded = Vec::with_capacity(data.len() + 144);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 128 != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                chunk[8 * i], chunk[8 * i + 1], chunk[8 * i + 2], chunk[8 * i + 3],
                chunk[8 * i + 4], chunk[8 * i + 5], chunk[8 * i + 6], chunk[8 * i + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA384_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 48];
    for i in 0..6 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// 384-bit unsigned integer stored as 6 little-endian u64 limbs.
#[derive(Clone, Copy, PartialEq, Eq)]
struct U384([u64; 6]);

const ZERO: U384 = U384([0; 6]);
const ONE: U384 = U384([1, 0, 0, 0, 0, 0]);

const P384_P: U384 = U384([
    0x00000000ffffffff, 0xffffffff00000000, 0xfffffffffffffffe,
    0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
]);
const P384_N: U384 = U384([
    0xecec196accc52973, 0x581a0db248b0a77a, 0xc7634d81f4372ddf,
    0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
]);
const P384_B: U384 = U384([
    0x2a85c8edd3ec2aef, 0xc656398d8a2ed19d, 0x0314088f5013875a,
    0x181d9c6efe814112, 0x988e056be3f82d19, 0xb3312fa7e23ee7e4,
]);
const P384_GX: U384 = U384([
    0x3a545e3872760ab7, 0x5502f25dbf55296c, 0x59f741e082542a38,
    0x6e1d3b628ba79b98, 0x8eb1c71ef320ad74, 0xaa87ca22be8b0537,
]);
const P384_GY: U384 = U384([
    0x7a431d7c90ea0e5f, 0x0a60b1ce1d7e819d, 0xe9da3113b5f0b8c0,
    0xf8f41dbd289a147c, 0x5d9e98bf9292dc29, 0x3617de4a96262c6f,
]);

impl U384 {
    fn from_be_bytes(b: &[u8; 48]) -> Self {
        let mut limbs = [0u64; 6];
        for i in 0..6 {
            let off = (5 - i) * 8;
            limbs[i] = u64::from_be_bytes([
                b[off], b[off + 1], b[off + 2], b[off + 3],
                b[off + 4], b[off + 5], b[off + 6], b[off + 7],
            ]);
        }
        Self(limbs)
    }

    fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }

    fn cmp_val(self, rhs: Self) -> std::cmp::Ordering {
        for i in (0..6).rev() {
            if self.0[i] != rhs.0[i] {
                return self.0[i].cmp(&rhs.0[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn add_raw(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 6];
        let mut carry = 0u128;
        for i in 0..6 {
            let s = u128::from(self.0[i]) + u128::from(rhs.0[i]) + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        (Self(out), carry != 0)
    }

    fn sub_raw(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 6];
        let mut borrow = 0i128;
        for i in 0..6 {
            let d = i128::from(self.0[i]) - i128::from(rhs.0[i]) - borrow;
            if d < 0 {
                out[i] = (d + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = d as u64;
                borrow = 0;
            }
        }
        (Self(out), borrow != 0)
    }

    fn bit(self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) != 0
    }
}

fn mod_add(a: U384, b: U384, m: U384) -> U384 {
    let (s, c) = a.add_raw(b);
    if c || s.cmp_val(m) != std::cmp::Ordering::Less {
        s.sub_raw(m).0
    } else {
        s
    }
}

fn mod_sub(a: U384, b: U384, m: U384) -> U384 {
    let (d, borrow) = a.sub_raw(b);
    if borrow { d.add_raw(m).0 } else { d }
}

fn mod_mul(a: U384, b: U384, m: U384) -> U384 {
    let mut acc = ZERO;
    for bit in (0..384).rev() {
        acc = mod_add(acc, acc, m);
        if b.bit(bit) {
            acc = mod_add(acc, a, m);
        }
    }
    acc
}

fn mod_pow(mut base: U384, exp: U384, m: U384) -> U384 {
    let mut res = ONE;
    for bit in 0..384 {
        if exp.bit(bit) {
            res = mod_mul(res, base, m);
        }
        base = mod_mul(base, base, m);
    }
    res
}

fn mod_inv(a: U384, m: U384) -> Option<U384> {
    if a.is_zero() {
        return None;
    }
    let exp = m.sub_raw(U384([2, 0, 0, 0, 0, 0])).0;
    Some(mod_pow(a, exp, m))
}

#[derive(Clone, Copy)]
struct JacPoint {
    x: U384,
    y: U384,
    z: U384,
}

impl JacPoint {
    const INF: Self = Self { x: ZERO, y: ONE, z: ZERO };

    fn from_affine(x: U384, y: U384) -> Self {
        Self { x, y, z: ONE }
    }

    fn double(self) -> Self {
        if self.z.is_zero() || self.y.is_zero() {
            return Self::INF;
        }
        let z2 = mod_mul(self.z, self.z, P384_P);
        let t1 = mod_sub(self.x, z2, P384_P);
        let t2 = mod_add(self.x, z2, P384_P);
        let m1 = mod_mul(t1, t2, P384_P);
        let m = mod_add(mod_add(m1, m1, P384_P), m1, P384_P);
        let y2 = mod_mul(self.y, self.y, P384_P);
        let xy2 = mod_mul(self.x, y2, P384_P);
        let s = mod_add(mod_add(xy2, xy2, P384_P), mod_add(xy2, xy2, P384_P), P384_P);
        let x3 = mod_sub(mod_mul(m, m, P384_P), mod_add(s, s, P384_P), P384_P);
        let y4 = mod_mul(y2, y2, P384_P);
        let y4_2 = mod_add(y4, y4, P384_P);
        let y4_4 = mod_add(y4_2, y4_2, P384_P);
        let y4_8 = mod_add(y4_4, y4_4, P384_P);
        let y3 = mod_sub(mod_mul(m, mod_sub(s, x3, P384_P), P384_P), y4_8, P384_P);
        let yz = mod_mul(self.y, self.z, P384_P);
        let z3 = mod_add(yz, yz, P384_P);
        Self { x: x3, y: y3, z: z3 }
    }

    fn add(self, q: Self) -> Self {
        if self.z.is_zero() {
            return q;
        }
        if q.z.is_zero() {
            return self;
        }
        let z1z1 = mod_mul(self.z, self.z, P384_P);
        let z2z2 = mod_mul(q.z, q.z, P384_P);
        let u1 = mod_mul(self.x, z2z2, P384_P);
        let u2 = mod_mul(q.x, z1z1, P384_P);
        let s1 = mod_mul(self.y, mod_mul(q.z, z2z2, P384_P), P384_P);
        let s2 = mod_mul(q.y, mod_mul(self.z, z1z1, P384_P), P384_P);
        let h = mod_sub(u2, u1, P384_P);
        let r = mod_sub(s2, s1, P384_P);
        if h.is_zero() {
            return if r.is_zero() { self.double() } else { Self::INF };
        }
        let h2 = mod_mul(h, h, P384_P);
        let h3 = mod_mul(h, h2, P384_P);
        let u1h2 = mod_mul(u1, h2, P384_P);
        let x3 = mod_sub(
            mod_sub(mod_mul(r, r, P384_P), h3, P384_P),
            mod_add(u1h2, u1h2, P384_P),
            P384_P,
        );
        let y3 = mod_sub(
            mod_mul(r, mod_sub(u1h2, x3, P384_P), P384_P),
            mod_mul(s1, h3, P384_P),
            P384_P,
        );
        let z3 = mod_mul(h, mod_mul(self.z, q.z, P384_P), P384_P);
        Self { x: x3, y: y3, z: z3 }
    }
}

fn scalar_mul_dual(u1: U384, g: JacPoint, u2: U384, q: JacPoint) -> JacPoint {
    let gq = g.add(q);
    let mut acc = JacPoint::INF;
    for bit in (0..384).rev() {
        acc = acc.double();
        match (u1.bit(bit), u2.bit(bit)) {
            (true, true) => acc = acc.add(gq),
            (true, false) => acc = acc.add(g),
            (false, true) => acc = acc.add(q),
            (false, false) => {}
        }
    }
    acc
}

fn parse_der_int_48(der: &[u8], pos: &mut usize) -> Option<[u8; 48]> {
    if *pos + 2 > der.len() || der[*pos] != 0x02 {
        return None;
    }
    let len = usize::from(der[*pos + 1]);
    *pos += 2;
    if *pos + len > der.len() || len == 0 {
        return None;
    }
    let mut slice = &der[*pos..*pos + len];
    *pos += len;
    if slice[0] & 0x80 != 0 {
        return None;
    }
    while slice.len() > 1 && slice[0] == 0 {
        slice = &slice[1..];
    }
    if slice.len() > 48 {
        return None;
    }
    let mut out = [0u8; 48];
    out[48 - slice.len()..].copy_from_slice(slice);
    Some(out)
}

fn parse_der_ecdsa_sig(der: &[u8]) -> Option<(U384, U384)> {
    if der.len() < 8 || der[0] != 0x30 {
        return None;
    }
    let (seq_len, mut pos) = if der[1] & 0x80 == 0 {
        (usize::from(der[1]), 2usize)
    } else if der[1] == 0x81 && der.len() > 3 {
        (usize::from(der[2]), 3usize)
    } else {
        return None;
    };
    if pos + seq_len != der.len() {
        return None;
    }
    let r = U384::from_be_bytes(&parse_der_int_48(der, &mut pos)?);
    let s = U384::from_be_bytes(&parse_der_int_48(der, &mut pos)?);
    if pos != der.len() {
        return None;
    }
    Some((r, s))
}

/// Verifies an ECDSA P-384 (`secp384r1`) + SHA-384 DER signature against a 97-byte uncompressed public key.
pub fn verify_p384_sha384(pubkey_uncompressed: &[u8], message: &[u8], der_sig: &[u8]) -> bool {
    if pubkey_uncompressed.len() != 97 || pubkey_uncompressed[0] != 0x04 {
        return false;
    }
    let mut xb = [0u8; 48];
    let mut yb = [0u8; 48];
    xb.copy_from_slice(&pubkey_uncompressed[1..49]);
    yb.copy_from_slice(&pubkey_uncompressed[49..97]);
    let qx = U384::from_be_bytes(&xb);
    let qy = U384::from_be_bytes(&yb);
    if qx.cmp_val(P384_P) != std::cmp::Ordering::Less
        || qy.cmp_val(P384_P) != std::cmp::Ordering::Less
    {
        return false;
    }
    // Check point lies on y^2 = x^3 - 3x + b (mod p)
    let lhs = mod_mul(qy, qy, P384_P);
    let x2 = mod_mul(qx, qx, P384_P);
    let x3 = mod_mul(x2, qx, P384_P);
    let three_x = mod_add(mod_add(qx, qx, P384_P), qx, P384_P);
    let rhs = mod_add(mod_sub(x3, three_x, P384_P), P384_B, P384_P);
    if lhs != rhs {
        return false;
    }
    let Some((r, s)) = parse_der_ecdsa_sig(der_sig) else {
        return false;
    };
    if r.is_zero()
        || s.is_zero()
        || r.cmp_val(P384_N) != std::cmp::Ordering::Less
        || s.cmp_val(P384_N) != std::cmp::Ordering::Less
    {
        return false;
    }
    let digest = sha384(message);
    let mut z = U384::from_be_bytes(&digest);
    if z.cmp_val(P384_N) != std::cmp::Ordering::Less {
        z = z.sub_raw(P384_N).0;
    }
    let Some(w) = mod_inv(s, P384_N) else {
        return false;
    };
    let u1 = mod_mul(z, w, P384_N);
    let u2 = mod_mul(r, w, P384_N);
    let pt = scalar_mul_dual(
        u1,
        JacPoint::from_affine(P384_GX, P384_GY),
        u2,
        JacPoint::from_affine(qx, qy),
    );
    if pt.z.is_zero() {
        return false;
    }
    let Some(z_inv) = mod_inv(pt.z, P384_P) else {
        return false;
    };
    let z_inv2 = mod_mul(z_inv, z_inv, P384_P);
    let mut x_aff = mod_mul(pt.x, z_inv2, P384_P);
    if x_aff.cmp_val(P384_N) != std::cmp::Ordering::Less {
        x_aff = x_aff.sub_raw(P384_N).0;
    }
    x_aff == r
}
