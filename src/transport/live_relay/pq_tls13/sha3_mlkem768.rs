//! Pure-Rust, zero-dependency FIPS 202 (SHA3 / SHAKE) and FIPS 203 ML-KEM-768
//! for TLS 1.3 hybrid post-quantum key exchange (`X25519MLKEM768`, group `0x11EC`).

const Q: i32 = 3329;
const N: usize = 256;
const K: usize = 3;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const MLKEM768_SS_LEN: usize = 32;

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(s: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        }
        for x in 0..5 {
            let t = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                s[x + 5 * y] ^= t;
            }
        }
        let mut cur = s[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = s[j];
            s[j] = cur.rotate_left(KECCAK_RHO[i]);
            cur = tmp;
        }
        for y in 0..5 {
            let base = 5 * y;
            let t = [s[base], s[base + 1], s[base + 2], s[base + 3], s[base + 4]];
            for x in 0..5 {
                s[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        s[0] ^= rc;
    }
}

fn sponge(rate: usize, domain: u8, input: &[u8], out: &mut [u8]) {
    let mut st = [0u64; 25];
    let mut pos = 0usize;
    let mut off = 0usize;
    while off < input.len() {
        let take = (rate - pos).min(input.len() - off);
        for i in 0..take {
            let idx = pos + i;
            st[idx / 8] ^= u64::from(input[off + i]) << ((idx % 8) * 8);
        }
        pos += take;
        off += take;
        if pos == rate {
            keccak_f1600(&mut st);
            pos = 0;
        }
    }
    st[pos / 8] ^= u64::from(domain) << ((pos % 8) * 8);
    st[(rate - 1) / 8] ^= 0x80u64 << (((rate - 1) % 8) * 8);
    keccak_f1600(&mut st);
    let mut out_off = 0usize;
    while out_off < out.len() {
        let take = rate.min(out.len() - out_off);
        for i in 0..take {
            out[out_off + i] = (st[i / 8] >> ((i % 8) * 8)) as u8;
        }
        out_off += take;
        if out_off < out.len() {
            keccak_f1600(&mut st);
        }
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    sponge(136, 0x06, data, &mut out);
    out
}

pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    sponge(72, 0x06, data, &mut out);
    out
}

pub fn shake128(data: &[u8], out: &mut [u8]) {
    sponge(168, 0x1F, data, out);
}

pub fn shake256(data: &[u8], out: &mut [u8]) {
    sponge(136, 0x1F, data, out);
}

const ZETAS: [i32; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

fn mod_q(x: i32) -> i32 {
    let r = x % Q;
    if r < 0 { r + Q } else { r }
}

type Poly = [i32; N];
type PolyVec = [Poly; K];

fn ntt(a: &mut Poly) {
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let z = ZETAS[k];
            k += 1;
            for j in start..(start + len) {
                let t = mod_q(z * a[j + len]);
                a[j + len] = mod_q(a[j] - t);
                a[j] = mod_q(a[j] + t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn inv_ntt(a: &mut Poly) {
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let z = ZETAS[k];
            k -= 1;
            for j in start..(start + len) {
                let t = a[j];
                a[j] = mod_q(t + a[j + len]);
                a[j + len] = mod_q(z * (a[j + len] - t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for x in a.iter_mut() {
        *x = mod_q(*x * 3303);
    }
}

fn mul_ntt(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..128 {
        let g = ZETAS[64 + i / 2];
        let gamma = if i % 2 == 0 { g } else { Q - g };
        let a0 = a[2 * i];
        let a1 = a[2 * i + 1];
        let b0 = b[2 * i];
        let b1 = b[2 * i + 1];
        out[2 * i] = mod_q(a0 * b0 + mod_q(a1 * b1) * gamma);
        out[2 * i + 1] = mod_q(a0 * b1 + a1 * b0);
    }
    out
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = mod_q(a[i] + b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = mod_q(a[i] - b[i]);
    }
    out
}

fn sample_ntt(rho: &[u8; 32], i: u8, j: u8) -> Poly {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = j;
    seed[33] = i;
    let mut buf = [0u8; 840];
    shake128(&seed, &mut buf);
    let mut poly = [0i32; N];
    let mut c = 0usize;
    let mut p = 0usize;
    while c < N && p + 2 < buf.len() {
        let d1 = i32::from(buf[p]) | ((i32::from(buf[p + 1]) & 0x0f) << 8);
        let d2 = (i32::from(buf[p + 1]) >> 4) | (i32::from(buf[p + 2]) << 4);
        p += 3;
        if d1 < Q {
            poly[c] = d1;
            c += 1;
        }
        if d2 < Q && c < N {
            poly[c] = d2;
            c += 1;
        }
    }
    poly
}

fn sample_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut seed = [0u8; 33];
    seed[..32].copy_from_slice(sigma);
    seed[32] = nonce;
    let mut buf = [0u8; 128];
    shake256(&seed, &mut buf);
    let mut poly = [0i32; N];
    for i in 0..N {
        let b = buf[i / 2];
        let nib = if i % 2 == 0 { b & 0x0f } else { b >> 4 };
        let a = i32::from((nib & 1) + ((nib >> 1) & 1));
        let c = i32::from(((nib >> 2) & 1) + ((nib >> 3) & 1));
        poly[i] = mod_q(a - c);
    }
    poly
}

fn encode_12(p: &Poly, out: &mut [u8]) {
    for i in 0..128 {
        let a = mod_q(p[2 * i]) as u16;
        let b = mod_q(p[2 * i + 1]) as u16;
        out[3 * i] = (a & 0xff) as u8;
        out[3 * i + 1] = ((a >> 8) | ((b & 0x0f) << 4)) as u8;
        out[3 * i + 2] = (b >> 4) as u8;
    }
}

fn decode_12(inp: &[u8]) -> Poly {
    let mut p = [0i32; N];
    for i in 0..128 {
        let b0 = i32::from(inp[3 * i]);
        let b1 = i32::from(inp[3 * i + 1]);
        let b2 = i32::from(inp[3 * i + 2]);
        p[2 * i] = b0 | ((b1 & 0x0f) << 8);
        p[2 * i + 1] = (b1 >> 4) | (b2 << 4);
    }
    p
}

fn compress(x: i32, d: u32) -> u32 {
    let num = (mod_q(x) as u64) << d;
    (((num + (Q as u64) / 2) / (Q as u64)) as u32) & ((1u32 << d) - 1)
}

fn decompress(y: u32, d: u32) -> i32 {
    let num = u64::from(y) * (Q as u64) + (1u64 << (d - 1));
    (num >> d) as i32
}

fn encode_bits(vals: &[u32; N], d: usize, out: &mut [u8]) {
    out.fill(0);
    let mut bit_pos = 0usize;
    for &v in vals {
        for b in 0..d {
            if ((v >> b) & 1) != 0 {
                out[bit_pos / 8] |= 1u8 << (bit_pos % 8);
            }
            bit_pos += 1;
        }
    }
}

fn decode_bits(inp: &[u8], d: usize) -> [u32; N] {
    let mut vals = [0u32; N];
    let mut bit_pos = 0usize;
    for v in vals.iter_mut() {
        let mut acc = 0u32;
        for b in 0..d {
            if ((inp[bit_pos / 8] >> (bit_pos % 8)) & 1) != 0 {
                acc |= 1u32 << b;
            }
            bit_pos += 1;
        }
        *v = acc;
    }
    vals
}

pub struct MlKem768KeyPair {
    pub ek: [u8; MLKEM768_EK_LEN],
    dk_pke: [u8; 1152],
    h_ek: [u8; 32],
    z: [u8; 32],
}

impl MlKem768KeyPair {
    pub fn keygen(d: [u8; 32], z: [u8; 32]) -> Self {
        let mut g_in = [0u8; 33];
        g_in[..32].copy_from_slice(&d);
        g_in[32] = K as u8;
        let g = sha3_512(&g_in);
        let mut rho = [0u8; 32];
        let mut sigma = [0u8; 32];
        rho.copy_from_slice(&g[..32]);
        sigma.copy_from_slice(&g[32..64]);

        let mut s_hat: PolyVec = [[0; N]; K];
        let mut e_hat: PolyVec = [[0; N]; K];
        for i in 0..K {
            s_hat[i] = sample_cbd2(&sigma, i as u8);
            ntt(&mut s_hat[i]);
            e_hat[i] = sample_cbd2(&sigma, (K + i) as u8);
            ntt(&mut e_hat[i]);
        }
        let mut t_hat: PolyVec = [[0; N]; K];
        for i in 0..K {
            let mut acc = e_hat[i];
            for j in 0..K {
                let a_ij = sample_ntt(&rho, i as u8, j as u8);
                acc = poly_add(&acc, &mul_ntt(&a_ij, &s_hat[j]));
            }
            t_hat[i] = acc;
        }
        let mut ek = [0u8; MLKEM768_EK_LEN];
        let mut dk_pke = [0u8; 1152];
        for i in 0..K {
            encode_12(&t_hat[i], &mut ek[i * 384..(i + 1) * 384]);
            encode_12(&s_hat[i], &mut dk_pke[i * 384..(i + 1) * 384]);
        }
        ek[1152..1184].copy_from_slice(&rho);
        let h_ek = sha3_256(&ek);
        Self { ek, dk_pke, h_ek, z }
    }

    pub fn decaps(&self, ct: &[u8; MLKEM768_CT_LEN]) -> [u8; MLKEM768_SS_LEN] {
        let mut u: PolyVec = [[0; N]; K];
        for i in 0..K {
            let raw = decode_bits(&ct[i * 320..(i + 1) * 320], 10);
            for j in 0..N {
                u[i][j] = decompress(raw[j], 10);
            }
            ntt(&mut u[i]);
        }
        let v_raw = decode_bits(&ct[960..1088], 4);
        let mut v = [0i32; N];
        for j in 0..N {
            v[j] = decompress(v_raw[j], 4);
        }
        let mut su = [0i32; N];
        for i in 0..K {
            let s_i = decode_12(&self.dk_pke[i * 384..(i + 1) * 384]);
            su = poly_add(&su, &mul_ntt(&s_i, &u[i]));
        }
        inv_ntt(&mut su);
        let w = poly_sub(&v, &su);
        let mut m_prime = [0u8; 32];
        let mut bits = [0u32; N];
        for i in 0..N {
            bits[i] = compress(w[i], 1);
        }
        encode_bits(&bits, 1, &mut m_prime);

        let mut g_in = [0u8; 64];
        g_in[..32].copy_from_slice(&m_prime);
        g_in[32..64].copy_from_slice(&self.h_ek);
        let g = sha3_512(&g_in);
        let mut k_prime = [0u8; 32];
        let mut r_prime = [0u8; 32];
        k_prime.copy_from_slice(&g[..32]);
        r_prime.copy_from_slice(&g[32..64]);

        let ct_prime = pke_encrypt(&self.ek, &m_prime, &r_prime);
        let mut j_in = Vec::with_capacity(32 + MLKEM768_CT_LEN);
        j_in.extend_from_slice(&self.z);
        j_in.extend_from_slice(ct);
        let mut k_bar = [0u8; 32];
        shake256(&j_in, &mut k_bar);

        let mut diff = 0u8;
        for i in 0..MLKEM768_CT_LEN {
            diff |= ct[i] ^ ct_prime[i];
        }
        let mask = 0u8.wrapping_sub(u8::from(diff == 0));
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = (k_prime[i] & mask) | (k_bar[i] & !mask);
        }
        out
    }
}

fn pke_encrypt(ek: &[u8; MLKEM768_EK_LEN], m: &[u8; 32], r: &[u8; 32]) -> [u8; MLKEM768_CT_LEN] {
    let mut t_hat: PolyVec = [[0; N]; K];
    for i in 0..K {
        t_hat[i] = decode_12(&ek[i * 384..(i + 1) * 384]);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[1152..1184]);
    let mut y_hat: PolyVec = [[0; N]; K];
    let mut e1: PolyVec = [[0; N]; K];
    for i in 0..K {
        y_hat[i] = sample_cbd2(r, i as u8);
        ntt(&mut y_hat[i]);
        e1[i] = sample_cbd2(r, (K + i) as u8);
    }
    let e2 = sample_cbd2(r, (2 * K) as u8);
    let mut ct = [0u8; MLKEM768_CT_LEN];
    for i in 0..K {
        let mut acc = [0i32; N];
        for j in 0..K {
            let a_ji = sample_ntt(&rho, j as u8, i as u8);
            acc = poly_add(&acc, &mul_ntt(&a_ji, &y_hat[j]));
        }
        inv_ntt(&mut acc);
        let u_i = poly_add(&acc, &e1[i]);
        let mut comp = [0u32; N];
        for k in 0..N {
            comp[k] = compress(u_i[k], 10);
        }
        encode_bits(&comp, 10, &mut ct[i * 320..(i + 1) * 320]);
    }
    let mut v_acc = [0i32; N];
    for i in 0..K {
        v_acc = poly_add(&v_acc, &mul_ntt(&t_hat[i], &y_hat[i]));
    }
    inv_ntt(&mut v_acc);
    let m_bits = decode_bits(m, 1);
    let mut mu = [0i32; N];
    for i in 0..N {
        mu[i] = decompress(m_bits[i], 1);
    }
    let v = poly_add(&poly_add(&v_acc, &e2), &mu);
    let mut v_comp = [0u32; N];
    for i in 0..N {
        v_comp[i] = compress(v[i], 4);
    }
    encode_bits(&v_comp, 4, &mut ct[960..1088]);
    ct
}

pub fn mlkem768_encaps(
    ek: &[u8; MLKEM768_EK_LEN],
    m: [u8; 32],
) -> ([u8; MLKEM768_CT_LEN], [u8; MLKEM768_SS_LEN]) {
    let h_ek = sha3_256(ek);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m);
    g_in[32..64].copy_from_slice(&h_ek);
    let g = sha3_512(&g_in);
    let mut ss = [0u8; 32];
    let mut r = [0u8; 32];
    ss.copy_from_slice(&g[..32]);
    r.copy_from_slice(&g[32..64]);
    (pke_encrypt(ek, &m, &r), ss)
}
