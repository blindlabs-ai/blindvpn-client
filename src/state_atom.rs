//! Single-writer 64-byte StateAtom64, 16-byte capability-authenticated
//! ActionSlot16, 16-FLOP critically damped cockpit state-space propagator,
//! and Markov-blanket StateAtomEngine.
//!
//! Pure 7-bit ASCII, zero external crates, 100% safe Rust, wasm32-clean.

use crate::sha256_hkdf::sha256;

/// Tunnel lifecycle state: Prominent Disclosure not yet accepted.
pub const TUN_DISCLOSURE_PENDING: u8 = 0;
/// Tunnel lifecycle state: Disclosure accepted, tunnel disconnected.
pub const TUN_DISCONNECTED: u8 = 1;
/// Tunnel lifecycle state: UI requested connect; awaiting kernel TUN proof.
pub const TUN_CONNECTING: u8 = 2;
/// Tunnel lifecycle state: Kernel confirmed live TUN fd (UI cannot forge).
pub const TUN_PROTECTED: u8 = 3;

/// Engine error code: last operation succeeded.
pub const ERR_OK: u8 = 0;
/// Engine error code: action rejected because Prominent Disclosure is pending.
pub const ERR_DISCLOSURE_REQUIRED: u8 = 1;
/// Engine error code: unknown op, non-zero reserved field, or illegal state transition.
pub const ERR_ILLEGAL_OP_OR_TRANSITION: u8 = 2;
/// Engine error code: invalid cap_tag32 MAC or non-increasing action_seq replay.
pub const ERR_BAD_MAC_OR_REPLAY: u8 = 3;

/// Status flag bit 0: user accepted Prominent Disclosure.
pub const FLAG_DISCLOSURE_ACCEPTED: u8 = 1 << 0;
/// Status flag bit 1: fail-closed egress kill-switch armed.
pub const FLAG_KILLSWITCH_ARMED: u8 = 1 << 1;
/// Status flag bit 2: kernel confirmed live TUN file descriptor.
pub const FLAG_TUN_FD_LIVE: u8 = 1 << 2;

/// Action op: accept Prominent Disclosure (0 -> 1).
pub const OP_ACCEPT_DISCLOSURE: u8 = 1;
/// Action op: request tunnel connection (1 -> 2 only, never 3).
pub const OP_CONNECT: u8 = 2;
/// Action op: disconnect active or connecting tunnel (2|3 -> 1).
pub const OP_DISCONNECT: u8 = 3;
/// Action op: select route_id (valid once disclosure is accepted).
pub const OP_SET_ROUTE: u8 = 4;

/// Default multi-hop count when Connect arg0 is 0.
pub const DEFAULT_HOPS: u8 = 2;

/// Natural frequency (rad/s) for the critically damped cockpit oscillator.
pub const SSM_OMEGA_RAD_S: f32 = 12.0;
/// Minimum integration step (240 Hz ceiling).
pub const SSM_DT_MIN: f32 = 1.0 / 240.0;
/// Maximum integration step (30 Hz floor).
pub const SSM_DT_MAX: f32 = 1.0 / 30.0;

const FNV1A32_OFFSET_BASIS: u32 = 0x811c_9dc5;
const FNV1A32_PRIME: u32 = 0x0100_0193;

/// Computes FNV-1a 32-bit checksum over an arbitrary byte slice.
pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash = FNV1A32_OFFSET_BASIS;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(FNV1A32_PRIME);
    }
    hash
}

/// Constant-time 32-bit equality check.
pub fn ct_eq_u32(a: u32, b: u32) -> bool {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 4 {
        diff |= ab[i] ^ bb[i];
        i += 1;
    }
    diff == 0
}

/// Computes the 32-bit capability tag as the first 4 little-endian bytes of
/// `sha256(cap_key[32] || slot_bytes[0..8])`.
pub fn compute_cap_tag32(cap_key: &[u8; 32], header8: &[u8; 8]) -> u32 {
    let mut buf = [0u8; 40];
    buf[0..32].copy_from_slice(cap_key);
    buf[32..40].copy_from_slice(header8);
    let digest = sha256(&buf);
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// Exact 64-byte, 64-byte-aligned single-cache-line truth atom.
///
/// Binary ABI (little-endian):
/// - `0..4`   `seq: u32` (seqlock: odd = write in progress)
/// - `4..5`   `tun_state: u8` (`0..=3`)
/// - `5..6`   `err_code: u8` (`0..=3`)
/// - `6..7`   `flags: u8` (bit0 disclosure, bit1 killswitch, bit2 tun_fd_live)
/// - `7..8`   `hops: u8`
/// - `8..12`  `last_action_seq: u32`
/// - `12..14` `disclosure_ver: u16`
/// - `14..16` `route_id: u16`
/// - `16..24` `rx_bytes: u64`
/// - `24..32` `tx_bytes: u64`
/// - `32..48` `ssm: [f32; 4]` (`[orb_pos, orb_vel, halo_pos, halo_vel]`)
/// - `48..52` `rtt_us: u32`
/// - `52..56` `uptime_s: u32`
/// - `56..60` `frame_tick: u32`
/// - `60..64` `check: u32` (FNV-1a 32 over bytes `4..60`)
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StateAtom64 {
    pub seq: u32,
    pub tun_state: u8,
    pub err_code: u8,
    pub flags: u8,
    pub hops: u8,
    pub last_action_seq: u32,
    pub disclosure_ver: u16,
    pub route_id: u16,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub ssm: [f32; 4],
    pub rtt_us: u32,
    pub uptime_s: u32,
    pub frame_tick: u32,
    pub check: u32,
}

impl Default for StateAtom64 {
    fn default() -> Self {
        let mut atom = Self {
            seq: 0,
            tun_state: TUN_DISCLOSURE_PENDING,
            err_code: ERR_OK,
            flags: 0,
            hops: 0,
            last_action_seq: 0,
            disclosure_ver: 0,
            route_id: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            ssm: [0.0; 4],
            rtt_us: 0,
            uptime_s: 0,
            frame_tick: 0,
            check: 0,
        };
        atom.check = atom.compute_check();
        atom
    }
}

impl StateAtom64 {
    /// Serializes all 15 fields into their exact little-endian 64-byte ABI layout.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&self.seq.to_le_bytes());
        out[4] = self.tun_state;
        out[5] = self.err_code;
        out[6] = self.flags;
        out[7] = self.hops;
        out[8..12].copy_from_slice(&self.last_action_seq.to_le_bytes());
        out[12..14].copy_from_slice(&self.disclosure_ver.to_le_bytes());
        out[14..16].copy_from_slice(&self.route_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.rx_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.tx_bytes.to_le_bytes());
        out[32..36].copy_from_slice(&self.ssm[0].to_le_bytes());
        out[36..40].copy_from_slice(&self.ssm[1].to_le_bytes());
        out[40..44].copy_from_slice(&self.ssm[2].to_le_bytes());
        out[44..48].copy_from_slice(&self.ssm[3].to_le_bytes());
        out[48..52].copy_from_slice(&self.rtt_us.to_le_bytes());
        out[52..56].copy_from_slice(&self.uptime_s.to_le_bytes());
        out[56..60].copy_from_slice(&self.frame_tick.to_le_bytes());
        out[60..64].copy_from_slice(&self.check.to_le_bytes());
        out
    }

    /// Deserializes an exact 64-byte little-endian ABI image into `StateAtom64`.
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        Self {
            seq: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            tun_state: bytes[4],
            err_code: bytes[5],
            flags: bytes[6],
            hops: bytes[7],
            last_action_seq: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            disclosure_ver: u16::from_le_bytes([bytes[12], bytes[13]]),
            route_id: u16::from_le_bytes([bytes[14], bytes[15]]),
            rx_bytes: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            tx_bytes: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            ssm: [
                f32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
                f32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]),
                f32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]),
                f32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]),
            ],
            rtt_us: u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]),
            uptime_s: u32::from_le_bytes([bytes[52], bytes[53], bytes[54], bytes[55]]),
            frame_tick: u32::from_le_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]),
            check: u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]),
        }
    }

    /// Computes FNV-1a 32 over payload bytes `4..60`.
    pub fn compute_check(&self) -> u32 {
        let bytes = self.to_bytes();
        fnv1a32(&bytes[4..60])
    }

    /// Returns a copy with `check` updated to match payload bytes `4..60`.
    pub fn with_valid_check(mut self) -> Self {
        self.check = self.compute_check();
        self
    }

    /// Returns `true` if `check` matches FNV-1a 32 over bytes `4..60`.
    pub fn verify_check(&self) -> bool {
        self.check == self.compute_check()
    }

    /// Returns `true` when the seqlock sequence number is odd (writer active).
    pub fn is_write_in_progress(&self) -> bool {
        (self.seq & 1) == 1
    }

    /// Returns `true` when `seq` is even (committed) and `check` verifies.
    pub fn is_consistent(&self) -> bool {
        !self.is_write_in_progress() && self.verify_check()
    }

    /// Executes a single-writer seqlock update cycle: bumps `seq` to odd before
    /// running `mutate`, recomputes `check`, then bumps `seq` to even.
    pub fn write_seqlock<R>(&mut self, mutate: impl FnOnce(&mut Self) -> R) -> R {
        self.seq = self.seq.wrapping_add(1) | 1;
        let result = mutate(self);
        self.check = self.compute_check();
        self.seq = self.seq.wrapping_add(1);
        result
    }

    /// Decodes a 64-byte snapshot only if seqlock `seq` is even and FNV-1a check matches.
    pub fn read_consistent_bytes(bytes: &[u8; 64]) -> Option<Self> {
        let atom = Self::from_bytes(bytes);
        if atom.is_consistent() {
            Some(atom)
        } else {
            None
        }
    }
}

/// Exact 16-byte, 16-byte-aligned UI request slot.
///
/// Binary ABI (little-endian):
/// - `0..4`   `action_seq: u32` (strictly increasing > `last_action_seq`)
/// - `4..5`   `op: u8` (`1..=4`)
/// - `5..6`   `arg0: u8` (`hops` for `Connect`)
/// - `6..8`   `arg1: u16` (`route_id` for `SetRoute`, optional `disclosure_ver`)
/// - `8..12`  `cap_tag32: u32` (LE first 4 bytes of `sha256(cap_key || bytes[0..8])`)
/// - `12..16` `reserved: u32` (must be `0`)
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionSlot16 {
    pub action_seq: u32,
    pub op: u8,
    pub arg0: u8,
    pub arg1: u16,
    pub cap_tag32: u32,
    pub reserved: u32,
}

impl ActionSlot16 {
    /// Constructs a signed `ActionSlot16` with `reserved = 0` and valid `cap_tag32`.
    pub fn signed(cap_key: &[u8; 32], action_seq: u32, op: u8, arg0: u8, arg1: u16) -> Self {
        let mut slot = Self {
            action_seq,
            op,
            arg0,
            arg1,
            cap_tag32: 0,
            reserved: 0,
        };
        slot.cap_tag32 = compute_cap_tag32(cap_key, &slot.header_bytes());
        slot
    }

    /// Returns the authenticated 8-byte header (`bytes[0..8]`).
    pub fn header_bytes(&self) -> [u8; 8] {
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(&self.action_seq.to_le_bytes());
        hdr[4] = self.op;
        hdr[5] = self.arg0;
        hdr[6..8].copy_from_slice(&self.arg1.to_le_bytes());
        hdr
    }

    /// Verifies `cap_tag32` in constant time against `cap_key`.
    pub fn verify_mac(&self, cap_key: &[u8; 32]) -> bool {
        let expected = compute_cap_tag32(cap_key, &self.header_bytes());
        ct_eq_u32(self.cap_tag32, expected)
    }

    /// Serializes all 6 fields into their exact little-endian 16-byte ABI layout.
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.action_seq.to_le_bytes());
        out[4] = self.op;
        out[5] = self.arg0;
        out[6..8].copy_from_slice(&self.arg1.to_le_bytes());
        out[8..12].copy_from_slice(&self.cap_tag32.to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    /// Deserializes an exact 16-byte little-endian ABI image into `ActionSlot16`.
    pub fn from_bytes(bytes: &[u8; 16]) -> Self {
        Self {
            action_seq: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            op: bytes[4],
            arg0: bytes[5],
            arg1: u16::from_le_bytes([bytes[6], bytes[7]]),
            cap_tag32: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            reserved: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        }
    }
}

#[inline]
fn lower_bound_f32(x: f32, lo: f32) -> f32 {
    f32::max(x, lo)
}

#[inline]
fn upper_bound_f32(x: f32, hi: f32) -> f32 {
    f32::min(x, hi)
}

/// Exact zero-order-hold discretization of a critically damped oscillator
/// (`omega = 12 rad/s`) driving two channels (`orb` and trailing `halo`) in
/// 16 FLOPs per tick after computing the shared 2x2 transition coefficients.
///
/// Target `u = min(tun_state, 3) / 3.0`. Integration step `dt` is bounded to
/// `[1/240, 1/30]` using `f32::min`/`f32::max` (never the panic-prone clamp method).
pub fn step_cockpit_ssm(h: &mut [f32; 4], tun_state: u8, dt_raw: f32) {
    let dt_clean = if dt_raw.is_finite() {
        dt_raw
    } else {
        1.0 / 120.0
    };
    let dt = upper_bound_f32(lower_bound_f32(dt_clean, SSM_DT_MIN), SSM_DT_MAX);
    let w = SSM_OMEGA_RAD_S;
    let wt = w * dt;
    let e = (-wt).exp();

    let a00 = e * (1.0 + wt);
    let a01 = e * dt;
    let a10 = -e * w * wt;
    let a11 = e * (1.0 - wt);

    let clamped_state = if tun_state > TUN_PROTECTED {
        TUN_PROTECTED
    } else {
        tun_state
    };
    let u_orb = f32::from(clamped_state) / 3.0;

    // Channel 0 (orb): 8 FLOPs (using b0 = 1 - a00, b1 = -a10)
    let dx0 = h[0] - u_orb;
    let x0_next = u_orb + a00 * dx0 + a01 * h[1];
    let v0_next = a10 * dx0 + a11 * h[1];

    // Channel 1 (halo trailing orb): 8 FLOPs (total = 16 FLOPs)
    let u_halo = x0_next;
    let dx1 = h[2] - u_halo;
    let x1_next = u_halo + a00 * dx1 + a01 * h[3];
    let v1_next = a10 * dx1 + a11 * h[3];

    h[0] = x0_next;
    h[1] = v0_next;
    h[2] = x1_next;
    h[3] = v1_next;
}

/// Single-writer Markov-blanket state machine owning `StateAtom64`.
///
/// The UI surface may only submit authenticated `ActionSlot16` requests and
/// can NEVER transition `tun_state` to `TUN_PROTECTED (3)`. Only
/// `kernel_confirm_tun(true)` from `TUN_CONNECTING (2)` can assert `Protected`.
#[derive(Debug, Clone)]
pub struct StateAtomEngine {
    atom: StateAtom64,
    cap_key: [u8; 32],
}

impl StateAtomEngine {
    /// Creates a new engine starting at `TUN_DISCLOSURE_PENDING (0)`.
    pub fn new(cap_key: [u8; 32]) -> Self {
        Self {
            atom: StateAtom64::default(),
            cap_key,
        }
    }

    /// Read-only view of the current `StateAtom64`.
    pub fn atom(&self) -> &StateAtom64 {
        &self.atom
    }

    /// Serializes the current committed `StateAtom64` to 64 little-endian bytes.
    pub fn snapshot_bytes(&self) -> [u8; 64] {
        self.atom.to_bytes()
    }

    /// Helper to mint an authenticated `ActionSlot16` for this engine's `cap_key`.
    pub fn sign_action(&self, action_seq: u32, op: u8, arg0: u8, arg1: u16) -> ActionSlot16 {
        ActionSlot16::signed(&self.cap_key, action_seq, op, arg0, arg1)
    }

    /// Validates and applies a UI `ActionSlot16` under seqlock discipline.
    ///
    /// Returns the resulting `err_code` (`ERR_OK` on accept). Rejected slots
    /// mutate nothing except `err_code` (plus seqlock `seq` and `check`).
    pub fn submit_action(&mut self, slot: &ActionSlot16) -> u8 {
        let mac_ok = slot.verify_mac(&self.cap_key);
        let seq_ok = slot.action_seq > self.atom.last_action_seq;
        if !(mac_ok & seq_ok) {
            return self.record_error(ERR_BAD_MAC_OR_REPLAY);
        }
        if slot.reserved != 0 {
            return self.record_error(ERR_ILLEGAL_OP_OR_TRANSITION);
        }

        let consented = (self.atom.flags & FLAG_DISCLOSURE_ACCEPTED) != 0;
        let state = self.atom.tun_state;

        match slot.op {
            OP_ACCEPT_DISCLOSURE => {
                if state != TUN_DISCLOSURE_PENDING {
                    return self.record_error(ERR_ILLEGAL_OP_OR_TRANSITION);
                }
                self.atom.write_seqlock(|a| {
                    a.tun_state = TUN_DISCONNECTED;
                    a.flags |= FLAG_DISCLOSURE_ACCEPTED;
                    a.disclosure_ver = if slot.arg1 != 0 { slot.arg1 } else { 1 };
                    a.last_action_seq = slot.action_seq;
                    a.err_code = ERR_OK;
                    a.err_code
                })
            }
            OP_CONNECT => {
                if state == TUN_DISCLOSURE_PENDING || !consented {
                    return self.record_error(ERR_DISCLOSURE_REQUIRED);
                }
                if state != TUN_DISCONNECTED {
                    return self.record_error(ERR_ILLEGAL_OP_OR_TRANSITION);
                }
                let hops = if slot.arg0 == 0 {
                    DEFAULT_HOPS
                } else {
                    slot.arg0
                };
                self.atom.write_seqlock(|a| {
                    a.tun_state = TUN_CONNECTING;
                    a.flags |= FLAG_KILLSWITCH_ARMED;
                    a.flags &= !FLAG_TUN_FD_LIVE;
                    a.hops = hops;
                    a.last_action_seq = slot.action_seq;
                    a.err_code = ERR_OK;
                    a.err_code
                })
            }
            OP_DISCONNECT => {
                if state != TUN_CONNECTING && state != TUN_PROTECTED {
                    return self.record_error(ERR_ILLEGAL_OP_OR_TRANSITION);
                }
                self.atom.write_seqlock(|a| {
                    a.tun_state = TUN_DISCONNECTED;
                    a.flags &= !(FLAG_TUN_FD_LIVE | FLAG_KILLSWITCH_ARMED);
                    a.last_action_seq = slot.action_seq;
                    a.err_code = ERR_OK;
                    a.err_code
                })
            }
            OP_SET_ROUTE => {
                if state == TUN_DISCLOSURE_PENDING || !consented {
                    return self.record_error(ERR_DISCLOSURE_REQUIRED);
                }
                self.atom.write_seqlock(|a| {
                    a.route_id = slot.arg1;
                    a.last_action_seq = slot.action_seq;
                    a.err_code = ERR_OK;
                    a.err_code
                })
            }
            _ => self.record_error(ERR_ILLEGAL_OP_OR_TRANSITION),
        }
    }

    /// Kernel-only authority callback confirming or revoking a live TUN fd.
    ///
    /// - `tun_fd_live == true`: moves `TUN_CONNECTING (2) -> TUN_PROTECTED (3)`
    ///   (idempotent in state `3`; fails closed in states `0` and `1`).
    /// - `tun_fd_live == false`: revokes `FLAG_TUN_FD_LIVE` and moves to
    ///   `TUN_DISCONNECTED (1)` if consented, or `TUN_DISCLOSURE_PENDING (0)` if not.
    pub fn kernel_confirm_tun(&mut self, tun_fd_live: bool) -> u8 {
        let consented = (self.atom.flags & FLAG_DISCLOSURE_ACCEPTED) != 0;
        if tun_fd_live {
            if !consented || self.atom.tun_state == TUN_DISCLOSURE_PENDING {
                return self.record_error(ERR_DISCLOSURE_REQUIRED);
            }
            if self.atom.tun_state != TUN_CONNECTING && self.atom.tun_state != TUN_PROTECTED {
                return self.record_error(ERR_ILLEGAL_OP_OR_TRANSITION);
            }
            self.atom.write_seqlock(|a| {
                a.tun_state = TUN_PROTECTED;
                a.flags |= FLAG_TUN_FD_LIVE;
                a.err_code = ERR_OK;
                a.err_code
            })
        } else {
            self.atom.write_seqlock(|a| {
                a.flags &= !FLAG_TUN_FD_LIVE;
                a.tun_state = if consented {
                    TUN_DISCONNECTED
                } else {
                    TUN_DISCLOSURE_PENDING
                };
                a.err_code = ERR_OK;
                a.err_code
            })
        }
    }

    /// Advances the cockpit state-space oscillator by `dt_raw` seconds under seqlock.
    pub fn tick_frame(&mut self, dt_raw: f32) {
        self.atom.write_seqlock(|a| {
            step_cockpit_ssm(&mut a.ssm, a.tun_state, dt_raw);
            a.frame_tick = a.frame_tick.wrapping_add(1);
        });
    }

    /// Updates byte/RTT/uptime telemetry counters under seqlock.
    pub fn update_telemetry(&mut self, rx_bytes: u64, tx_bytes: u64, rtt_us: u32, uptime_s: u32) {
        self.atom.write_seqlock(|a| {
            a.rx_bytes = rx_bytes;
            a.tx_bytes = tx_bytes;
            a.rtt_us = rtt_us;
            a.uptime_s = uptime_s;
        });
    }

    fn record_error(&mut self, code: u8) -> u8 {
        self.atom.write_seqlock(|a| {
            a.err_code = code;
            a.err_code
        })
    }
}
