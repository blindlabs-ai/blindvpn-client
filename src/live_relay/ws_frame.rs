use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sha256_hkdf::sha256;
use crate::VpnError;

use super::consts::{WS_GUID, WS_MAX_FRAME_PAYLOAD, WS_OP_BINARY, WS_OP_CLOSE};

static MASK_NONCE_CTR: AtomicU64 = AtomicU64::new(1);

pub(super) fn map_io(e: io::Error) -> VpnError {
    VpnError::IoError(e.to_string())
}

/// Pure-Rust SHA-1 (RFC 3174), used solely for RFC 6455 `Sec-WebSocket-Accept`.
pub fn rfc6455_ws_accept_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Pure-Rust RFC 4648 standard Base64 encoder.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i];
        let b1 = input.get(i + 1).copied().unwrap_or(0);
        let b2 = input.get(i + 2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let c0 = ((n >> 18) & 0x3f) as usize;
        let c1 = ((n >> 12) & 0x3f) as usize;
        let c2 = ((n >> 6) & 0x3f) as usize;
        let c3 = (n & 0x3f) as usize;
        out.push(char::from(TABLE[c0]));
        out.push(char::from(TABLE[c1]));
        if i + 1 < input.len() {
            out.push(char::from(TABLE[c2]));
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(char::from(TABLE[c3]));
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Computes exact RFC 6455 `Sec-WebSocket-Accept = Base64(SHA1(key + GUID))`.
pub fn compute_ws_accept(sec_websocket_key: &str) -> String {
    let mut buf = Vec::with_capacity(sec_websocket_key.len() + WS_GUID.len());
    buf.extend_from_slice(sec_websocket_key.trim().as_bytes());
    buf.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&rfc6455_ws_accept_digest(&buf))
}

pub(super) fn next_ws_nonce_16() -> [u8; 16] {
    let seq = MASK_NONCE_CTR.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut seed = [0u8; 32];
    seed[0..8].copy_from_slice(&seq.to_le_bytes());
    seed[8..24].copy_from_slice(&nanos.to_le_bytes());
    seed[24..28].copy_from_slice(&std::process::id().to_le_bytes());
    seed[28..32].copy_from_slice(b"BVWS");
    let digest = sha256(&seed);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub(super) fn next_ws_mask() -> [u8; 4] {
    let n = next_ws_nonce_16();
    [n[0], n[1], n[2], n[3]]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Streaming RFC 6455 WebSocket frame reader supporting payloads up to 64 KiB.
pub fn read_ws_frame_from_stream<R: Read>(r: &mut R) -> Result<WsFrame, VpnError> {
    let mut hdr = [0u8; 2];
    r.read_exact(&mut hdr).map_err(map_io)?;
    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let len7 = hdr[1] & 0x7f;

    let plen = if len7 <= 125 {
        usize::from(len7)
    } else if len7 == 126 {
        let mut ext = [0u8; 2];
        r.read_exact(&mut ext).map_err(map_io)?;
        usize::from(u16::from_be_bytes(ext))
    } else {
        let mut ext = [0u8; 8];
        r.read_exact(&mut ext).map_err(map_io)?;
        let n = u64::from_be_bytes(ext);
        if n > WS_MAX_FRAME_PAYLOAD as u64 {
            return Err(VpnError::InvalidLength);
        }
        n as usize
    };

    if plen > WS_MAX_FRAME_PAYLOAD {
        return Err(VpnError::InvalidLength);
    }

    let mask = if masked {
        let mut m = [0u8; 4];
        r.read_exact(&mut m).map_err(map_io)?;
        Some(m)
    } else {
        None
    };

    let mut payload = vec![0u8; plen];
    if plen > 0 {
        r.read_exact(&mut payload).map_err(map_io)?;
    }
    if let Some(mk) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mk[i & 3];
        }
    }

    Ok(WsFrame { fin, opcode, payload })
}

/// Streaming RFC 6455 WebSocket frame writer supporting arbitrary opcodes (binary, ping, pong, close).
pub fn write_ws_frame<W: Write>(
    w: &mut W,
    opcode: u8,
    payload: &[u8],
    mask_key: Option<[u8; 4]>,
) -> Result<(), VpnError> {
    if payload.len() > WS_MAX_FRAME_PAYLOAD {
        return Err(VpnError::InvalidLength);
    }
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask_key.is_some() { 0x80u8 } else { 0x00u8 };
    let len = payload.len();
    if len <= 125 {
        out.push(mask_bit | (len as u8));
    } else if len <= 65_535 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(mk) = mask_key {
        out.extend_from_slice(&mk);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mk[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    w.write_all(&out).map_err(map_io)?;
    w.flush().map_err(map_io)
}

/// Streaming RFC 6455 binary WebSocket frame writer (`opcode = 0x02`, `FIN = 1`).
pub fn write_ws_binary_frame<W: Write>(
    w: &mut W,
    payload: &[u8],
    mask_key: Option<[u8; 4]>,
) -> Result<(), VpnError> {
    write_ws_frame(w, WS_OP_BINARY, payload, mask_key)
}

pub(super) fn parse_http_header<'a>(req: &'a str, name: &str) -> Option<&'a str> {
    for line in req.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

pub(super) fn encode_connect_frame(host: &str, port: u16) -> Result<Vec<u8>, VpnError> {
    let hb = host.as_bytes();
    if hb.is_empty() || hb.len() > 255 {
        return Err(VpnError::InvalidInput);
    }
    let mut payload = Vec::with_capacity(5 + hb.len());
    payload.push(0x01);
    payload.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    payload.extend_from_slice(hb);
    payload.extend_from_slice(&port.to_be_bytes());
    Ok(payload)
}

pub(super) fn decode_connect_frame(payload: &[u8]) -> Result<(String, u16), &'static str> {
    if payload.len() < 5 || payload[0] != 0x01 {
        return Err("invalid_connect_frame");
    }
    let host_len = usize::from(u16::from_be_bytes([payload[1], payload[2]]));
    if host_len == 0 || host_len > 255 || payload.len() != 3 + host_len + 2 {
        return Err("invalid_connect_frame");
    }
    let host = std::str::from_utf8(&payload[3..3 + host_len])
        .map_err(|_| "invalid_host_utf8")?
        .to_owned();
    let port = u16::from_be_bytes([payload[3 + host_len], payload[4 + host_len]]);
    Ok((host, port))
}

pub(super) fn send_ws_error_and_close<W: Write>(w: &mut W, err_msg: &str) {
    let mut err_payload = Vec::with_capacity(1 + err_msg.len().min(200));
    err_payload.push(0x01);
    let trimmed = err_msg.as_bytes();
    let take_n = trimmed.len().min(200);
    err_payload.extend_from_slice(&trimmed[..take_n]);
    let _ = write_ws_binary_frame(w, &err_payload, None);
    let _ = write_ws_frame(w, WS_OP_CLOSE, &[], None);
}
