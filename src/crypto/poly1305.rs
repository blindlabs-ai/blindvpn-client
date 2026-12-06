//! Pure-Rust RFC 8439 Poly1305 one-time authenticator.

const MASK_26: u64 = 0x03ff_ffff;

/// Constant-time 16-byte tag equality check.
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

struct Poly1305 {
    r: [u64; 5],
    s5: [u64; 4],
    pad_lo: u64,
    pad_hi: u64,
    h: [u64; 5],
}

impl Poly1305 {
    fn new(otk: &[u8; 32]) -> Self {
        let r_lo = u64::from_le_bytes([
            otk[0], otk[1], otk[2], otk[3], otk[4], otk[5], otk[6], otk[7],
        ]) & 0x0fff_fffc_0fff_ffff;
        let r_hi = u64::from_le_bytes([
            otk[8], otk[9], otk[10], otk[11], otk[12], otk[13], otk[14], otk[15],
        ]) & 0x0fff_fffc_0fff_fffc;
        let r = [
            r_lo & MASK_26,
            (r_lo >> 26) & MASK_26,
            ((r_lo >> 52) | (r_hi << 12)) & MASK_26,
            (r_hi >> 14) & MASK_26,
            (r_hi >> 40) & MASK_26,
        ];
        let pad_lo = u64::from_le_bytes([
            otk[16], otk[17], otk[18], otk[19], otk[20], otk[21], otk[22], otk[23],
        ]);
        let pad_hi = u64::from_le_bytes([
            otk[24], otk[25], otk[26], otk[27], otk[28], otk[29], otk[30], otk[31],
        ]);
        Self {
            r,
            s5: [r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5],
            pad_lo,
            pad_hi,
            h: [0u64; 5],
        }
    }

    #[inline(always)]
    fn process_words(&mut self, w0: u64, w1: u64, hibit: u64) {
        self.h[0] += w0 & MASK_26;
        self.h[1] += (w0 >> 26) & MASK_26;
        self.h[2] += ((w0 >> 52) | (w1 << 12)) & MASK_26;
        self.h[3] += (w1 >> 14) & MASK_26;
        self.h[4] += (w1 >> 40) | (hibit << 24);

        let (h0, h1, h2, h3, h4) = (
            u128::from(self.h[0]),
            u128::from(self.h[1]),
            u128::from(self.h[2]),
            u128::from(self.h[3]),
            u128::from(self.h[4]),
        );
        let (r0, r1, r2, r3, r4) = (
            u128::from(self.r[0]),
            u128::from(self.r[1]),
            u128::from(self.r[2]),
            u128::from(self.r[3]),
            u128::from(self.r[4]),
        );
        let (s1, s2, s3, s4) = (
            u128::from(self.s5[0]),
            u128::from(self.s5[1]),
            u128::from(self.s5[2]),
            u128::from(self.s5[3]),
        );

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        self.h[0] = (d0 as u64) & MASK_26;
        d1 += c;
        c = d1 >> 26;
        self.h[1] = (d1 as u64) & MASK_26;
        d2 += c;
        c = d2 >> 26;
        self.h[2] = (d2 as u64) & MASK_26;
        d3 += c;
        c = d3 >> 26;
        self.h[3] = (d3 as u64) & MASK_26;
        d4 += c;
        c = d4 >> 26;
        self.h[4] = (d4 as u64) & MASK_26;
        self.h[0] += (c as u64) * 5;
        let c0 = self.h[0] >> 26;
        self.h[0] &= MASK_26;
        self.h[1] += c0;
    }

    fn process_block(&mut self, blk16: &[u8; 16], hibit: u64) {
        let w0 = u64::from_le_bytes([
            blk16[0], blk16[1], blk16[2], blk16[3], blk16[4], blk16[5], blk16[6], blk16[7],
        ]);
        let w1 = u64::from_le_bytes([
            blk16[8], blk16[9], blk16[10], blk16[11], blk16[12], blk16[13], blk16[14], blk16[15],
        ]);
        self.process_words(w0, w1, hibit);
    }

    fn update_padded_16(&mut self, data: &[u8]) {
        let mut chunks = data.chunks_exact(16);
        for c in &mut chunks {
            let w0 = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            let w1 = u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
            self.process_words(w0, w1, 1);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut blk = [0u8; 16];
            blk[..rem.len()].copy_from_slice(rem);
            self.process_block(&blk, 1);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let mut c = self.h[1] >> 26;
        self.h[1] &= MASK_26;
        self.h[2] += c;
        c = self.h[2] >> 26;
        self.h[2] &= MASK_26;
        self.h[3] += c;
        c = self.h[3] >> 26;
        self.h[3] &= MASK_26;
        self.h[4] += c;
        c = self.h[4] >> 26;
        self.h[4] &= MASK_26;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= MASK_26;
        self.h[1] += c;

        let mut g0 = self.h[0] + 5;
        c = g0 >> 26;
        g0 &= MASK_26;
        let mut g1 = self.h[1] + c;
        c = g1 >> 26;
        g1 &= MASK_26;
        let mut g2 = self.h[2] + c;
        c = g2 >> 26;
        g2 &= MASK_26;
        let mut g3 = self.h[3] + c;
        c = g3 >> 26;
        g3 &= MASK_26;
        let g4 = self.h[4].wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        let nmask = !mask;
        let f0 = (self.h[0] & nmask) | (g0 & mask);
        let f1 = (self.h[1] & nmask) | (g1 & mask);
        let f2 = (self.h[2] & nmask) | (g2 & mask);
        let f3 = (self.h[3] & nmask) | (g3 & mask);
        let f4 = (self.h[4] & nmask) | (g4 & mask);
        let acc_lo = f0 | (f1 << 26) | (f2 << 52);
        let acc_hi = (f2 >> 12) | (f3 << 14) | (f4 << 40);
        let (sum_lo, carry) = acc_lo.overflowing_add(self.pad_lo);
        let sum_hi = acc_hi
            .wrapping_add(self.pad_hi)
            .wrapping_add(u64::from(carry));
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&sum_lo.to_le_bytes());
        out[8..16].copy_from_slice(&sum_hi.to_le_bytes());
        out
    }
}

/// Computes the RFC 8439 AEAD Poly1305 tag over `aad` and `ciphertext`.
pub fn poly1305_mac(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut st = Poly1305::new(otk);
    st.update_padded_16(aad);
    st.update_padded_16(ciphertext);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    st.process_block(&lens, 1);
    st.finalize()
}
