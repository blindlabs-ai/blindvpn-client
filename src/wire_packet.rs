//! `BVPN0001` authenticated wire packet framing & 1024-packet sliding
//! zero-allocation anti-replay window.

use crate::chacha_poly::{
    chacha20_poly1305_open_into, chacha20_poly1305_seal_in_place, TAG_LEN,
};
use crate::compress_frame::{
    decode_pre_aead_frame, encode_pre_aead_frame, CompressOptions, CompressStats,
};
use crate::{BVPN_MAGIC, VpnError};

pub const WIRE_HEADER_LEN: usize = 28;
pub const MAX_WIRE_PAYLOAD: usize = 65_535;
pub const FLAG_FEC_SHARD: u8 = 0x04;
pub const FLAG_PRE_AEAD_FRAME: u8 = 0x80;
pub const REPLAY_WINDOW_SIZE: u64 = 1024;

pub const MSG_DATA: u8 = 0x01;
pub const MSG_KEEPALIVE: u8 = 0x02;
pub const MSG_ONION_ENTRY: u8 = 0x03;
pub const MSG_HANDSHAKE_INIT: u8 = 0x10;
pub const MSG_HANDSHAKE_RESP: u8 = 0x11;

/// Derives a unique 96-bit AEAD nonce from `(session_id, counter)`.
pub fn nonce_from_counter(session_id: u64, counter: u64) -> [u8; 12] {
    let sid = session_id.to_le_bytes();
    let ctr = counter.to_le_bytes();
    [
        sid[0], sid[1], sid[2], sid[3], ctr[0], ctr[1], ctr[2], ctr[3], ctr[4], ctr[5], ctr[6],
        ctr[7],
    ]
}

/// Zero-allocation 1024-packet sliding anti-replay window (`[u64; 16]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayWindow1024 {
    highest: u64,
    bitmap: [u64; 16],
    initialized: bool,
}

/// Backwards-compatible type alias upgrading all `ReplayWindow64` callers to 1024 packets.
pub type ReplayWindow64 = ReplayWindow1024;

impl Default for ReplayWindow1024 {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow1024 {
    pub fn new() -> Self {
        Self {
            highest: 0,
            bitmap: [0u64; 16],
            initialized: false,
        }
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }

    /// Returns `true` and marks `counter` as seen if fresh; returns `false` on
    /// duplicate or stale counter outside the 1024-packet window.
    pub fn check_and_accept(&mut self, counter: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = counter;
            self.bitmap = [0u64; 16];
            self.bitmap[0] = 1;
            return true;
        }
        if counter > self.highest {
            let shift = counter - self.highest;
            if shift >= REPLAY_WINDOW_SIZE {
                self.bitmap = [0u64; 16];
                self.bitmap[0] = 1;
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                for dst in (0..16).rev() {
                    if dst < word_shift {
                        self.bitmap[dst] = 0;
                    } else {
                        let src = dst - word_shift;
                        let mut val = self.bitmap[src] << bit_shift;
                        if bit_shift != 0 && src > 0 {
                            val |= self.bitmap[src - 1] >> (64 - bit_shift);
                        }
                        self.bitmap[dst] = val;
                    }
                }
                self.bitmap[0] |= 1;
            }
            self.highest = counter;
            return true;
        }
        let delta = self.highest - counter;
        if delta >= REPLAY_WINDOW_SIZE {
            return false;
        }
        let word = (delta / 64) as usize;
        let bit = 1u64 << ((delta % 64) as u32);
        if (self.bitmap[word] & bit) != 0 {
            return false;
        }
        self.bitmap[word] |= bit;
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireHeader {
    pub msg_type: u8,
    pub flags: u8,
    pub session_id: u64,
    pub counter: u64,
}

pub type WirePacketHeader = WireHeader;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirePacket {
    pub msg_type: u8,
    pub flags: u8,
    pub session_id: u64,
    pub counter: u64,
    pub payload: Vec<u8>,
}

impl WirePacket {
    pub fn encode(&self, key: &[u8; 32]) -> Result<Vec<u8>, VpnError> {
        seal_wire_packet(
            key,
            self.msg_type,
            self.flags,
            self.session_id,
            self.counter,
            &self.payload,
        )
    }

    pub fn decode(
        key: &[u8; 32],
        frame: &[u8],
        replay: Option<&mut ReplayWindow64>,
    ) -> Result<Self, VpnError> {
        open_wire_packet(key, frame, replay)
    }
}

/// Seals a `BVPN0001` wire frame into `out` (reusing its capacity to avoid
/// per-packet heap allocations on hot TUN/UDP bursts).
pub fn seal_wire_packet_into(
    key: &[u8; 32],
    msg_type: u8,
    flags: u8,
    session_id: u64,
    counter: u64,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), VpnError> {
    if plaintext.len() > MAX_WIRE_PAYLOAD {
        return Err(VpnError::InvalidLength);
    }
    let ct_end = WIRE_HEADER_LEN + plaintext.len();
    out.clear();
    out.reserve(ct_end + TAG_LEN);

    let mut header = [0u8; WIRE_HEADER_LEN];
    header[0..8].copy_from_slice(&BVPN_MAGIC);
    header[8] = msg_type;
    header[9] = flags;
    header[10..12].copy_from_slice(&(plaintext.len() as u16).to_le_bytes());
    header[12..20].copy_from_slice(&session_id.to_le_bytes());
    header[20..28].copy_from_slice(&counter.to_le_bytes());

    out.extend_from_slice(&header);
    out.extend_from_slice(plaintext);

    let nonce = nonce_from_counter(session_id, counter);
    let tag =
        chacha20_poly1305_seal_in_place(key, &nonce, &header, &mut out[WIRE_HEADER_LEN..ct_end]);
    out.extend_from_slice(&tag);
    Ok(())
}

/// Seals a `BVPN0001` wire frame:
/// `[8B magic][1B msg_type][1B flags][2B payload_len][8B session_id][8B counter][ciphertext][16B tag]`.
pub fn seal_wire_packet(
    key: &[u8; 32],
    msg_type: u8,
    flags: u8,
    session_id: u64,
    counter: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, VpnError> {
    let mut out = Vec::with_capacity(WIRE_HEADER_LEN + plaintext.len() + TAG_LEN);
    seal_wire_packet_into(key, msg_type, flags, session_id, counter, plaintext, &mut out)?;
    Ok(out)
}

/// Seals a `BVPN0001` wire frame with stateless entropy-gated pre-AEAD
/// compression (and optional constant-size bucket padding) strictly before
/// `ChaCha20-Poly1305` encryption.
pub fn seal_wire_packet_with_opts(
    key: &[u8; 32],
    msg_type: u8,
    flags: u8,
    session_id: u64,
    counter: u64,
    plaintext: &[u8],
    opts: CompressOptions,
) -> Result<(Vec<u8>, CompressStats), VpnError> {
    let (encoded, stats) = encode_pre_aead_frame(plaintext, opts)?;
    let frame = seal_wire_packet(
        key,
        msg_type,
        flags | FLAG_PRE_AEAD_FRAME,
        session_id,
        counter,
        &encoded,
    )?;
    Ok((frame, stats))
}

fn open_wire_packet_into_opt(
    key: &[u8; 32],
    frame: &[u8],
    replay: Option<&mut ReplayWindow1024>,
    out_payload: &mut Vec<u8>,
) -> Result<WireHeader, VpnError> {
    if frame.len() < WIRE_HEADER_LEN + TAG_LEN {
        out_payload.clear();
        return Err(VpnError::InvalidLength);
    }
    let header = &frame[0..WIRE_HEADER_LEN];
    if &header[0..8] != &BVPN_MAGIC[..] {
        out_payload.clear();
        return Err(VpnError::BadMagic);
    }
    let msg_type = header[8];
    let flags = header[9];
    let declared_len = usize::from(u16::from_le_bytes([header[10], header[11]]));
    if frame.len() != WIRE_HEADER_LEN + declared_len + TAG_LEN {
        out_payload.clear();
        return Err(VpnError::InvalidLength);
    }
    let session_id = u64::from_le_bytes([
        header[12], header[13], header[14], header[15], header[16], header[17], header[18],
        header[19],
    ]);
    let counter = u64::from_le_bytes([
        header[20], header[21], header[22], header[23], header[24], header[25], header[26],
        header[27],
    ]);

    let ct_end = WIRE_HEADER_LEN + declared_len;
    let ct = &frame[WIRE_HEADER_LEN..ct_end];
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&frame[ct_end..ct_end + TAG_LEN]);

    let nonce = nonce_from_counter(session_id, counter);
    chacha20_poly1305_open_into(key, &nonce, header, ct, &tag, out_payload)?;
    if (flags & FLAG_PRE_AEAD_FRAME) != 0 {
        let decoded = match decode_pre_aead_frame(out_payload) {
            Ok(v) => v,
            Err(e) => {
                out_payload.clear();
                return Err(e);
            }
        };
        out_payload.clear();
        out_payload.extend_from_slice(&decoded);
    }
    if let Some(win) = replay {
        if !win.check_and_accept(counter) {
            out_payload.clear();
            return Err(VpnError::ReplayDetected);
        }
    }
    Ok(WireHeader {
        msg_type,
        flags,
        session_id,
        counter,
    })
}

/// Zero-allocation RX open: authenticates `frame` into `out_payload` (reusing its
/// heap capacity) and advances `replay` only after AEAD verification succeeds.
pub fn open_wire_packet_into(
    key: &[u8; 32],
    frame: &[u8],
    replay: &mut ReplayWindow1024,
    out_payload: &mut Vec<u8>,
) -> Result<WireHeader, VpnError> {
    open_wire_packet_into_opt(key, frame, Some(replay), out_payload)
}

/// Opens and authenticates a `BVPN0001` wire frame, checking the anti-replay
/// window after AEAD verification so unauthenticated packets cannot advance it.
pub fn open_wire_packet(
    key: &[u8; 32],
    frame: &[u8],
    replay: Option<&mut ReplayWindow64>,
) -> Result<WirePacket, VpnError> {
    let mut payload = Vec::new();
    let hdr = open_wire_packet_into_opt(key, frame, replay, &mut payload)?;
    Ok(WirePacket {
        msg_type: hdr.msg_type,
        flags: hdr.flags,
        session_id: hdr.session_id,
        counter: hdr.counter,
        payload,
    })
}
