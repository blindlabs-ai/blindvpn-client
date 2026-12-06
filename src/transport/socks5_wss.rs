//! Target-independent RFC 1928 SOCKS5 & RFC 6455 WebSocket binary stealth
//! codecs plus `#[cfg(not(target_arch = "wasm32"))]` native relay re-export.

use crate::dns_turbo;
use crate::stream_qos::{self, StreamPlatform};
use crate::VpnError;

#[cfg(not(target_arch = "wasm32"))]
pub use crate::native_relay;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5TurboDecision {
    SinkholeTracker,
    StreamPriority(StreamPlatform),
    Standard,
}

/// Classifies a SOCKS5 destination address with strict negative-only tracker
/// sinkholing (`is_tracker_domain || is_streaming_tracker_host`) while passing
/// all unseen domains and raw IPv4/IPv6 targets cleanly.
pub fn classify_socks5_target(addr: &Socks5Addr) -> Socks5TurboDecision {
    match addr {
        Socks5Addr::Domain(dom) => {
            let mut clean = dom.as_bytes();
            while clean.last().copied() == Some(b'.') {
                clean = clean
                    .get(..clean.len().saturating_sub(1))
                    .unwrap_or(&[]);
            }
            if dns_turbo::is_tracker_domain(clean)
                || stream_qos::is_streaming_tracker_host(clean)
            {
                return Socks5TurboDecision::SinkholeTracker;
            }
            let policy = stream_qos::classify_stream_host(clean);
            if policy.priority_lane == 0 {
                Socks5TurboDecision::StreamPriority(policy.platform)
            } else {
                Socks5TurboDecision::Standard
            }
        }
        Socks5Addr::Ipv4(_) | Socks5Addr::Ipv6(_) => Socks5TurboDecision::Standard,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Addr {
    Ipv4([u8; 4]),
    Domain(String),
    Ipv6([u8; 16]),
}

impl Socks5Addr {
    pub fn to_host_string(&self) -> String {
        match self {
            Self::Ipv4(ip) => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
            Self::Domain(d) => d.clone(),
            Self::Ipv6(ip) => format!(
                "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:\
                 {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7], ip[8], ip[9], ip[10],
                ip[11], ip[12], ip[13], ip[14], ip[15]
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5ConnectReq {
    pub addr: Socks5Addr,
    pub port: u16,
}

/// Parses an RFC 1928 greeting `[0x05, NMETHODS, METHODS...]` and returns
/// `Ok(true)` if NO-AUTH (`0x00`) is offered.
pub fn parse_socks5_greeting(buf: &[u8]) -> Result<bool, VpnError> {
    if buf.len() < 3 {
        return Err(VpnError::InvalidLength);
    }
    if buf.first().copied() != Some(0x05) {
        return Err(VpnError::InvalidInput);
    }
    let n = usize::from(*buf.get(1).ok_or(VpnError::InvalidLength)?);
    if n == 0 || buf.len() < 2 + n {
        return Err(VpnError::InvalidLength);
    }
    let methods = buf.get(2..2 + n).ok_or(VpnError::InvalidLength)?;
    Ok(methods.contains(&0x00))
}

pub fn encode_socks5_method_ok() -> [u8; 2] {
    [0x05, 0x00]
}

/// Parses an RFC 1928 `CONNECT` (`CMD=0x01`) request, returning `(req, consumed)`.
pub fn parse_socks5_connect(buf: &[u8]) -> Result<(Socks5ConnectReq, usize), VpnError> {
    if buf.len() < 7 {
        return Err(VpnError::InvalidLength);
    }
    if buf.first().copied() != Some(0x05)
        || buf.get(1).copied() != Some(0x01)
        || buf.get(2).copied() != Some(0x00)
    {
        return Err(VpnError::InvalidInput);
    }
    let atyp = *buf.get(3).ok_or(VpnError::InvalidLength)?;
    let (addr, off) = match atyp {
        0x01 => {
            if buf.len() < 10 {
                return Err(VpnError::InvalidLength);
            }
            let mut ip = [0u8; 4];
            ip.copy_from_slice(buf.get(4..8).ok_or(VpnError::InvalidLength)?);
            (Socks5Addr::Ipv4(ip), 8usize)
        }
        0x03 => {
            let dlen = usize::from(*buf.get(4).ok_or(VpnError::InvalidLength)?);
            if dlen == 0 || buf.len() < 5 + dlen + 2 {
                return Err(VpnError::InvalidLength);
            }
            let dom_slice = buf.get(5..5 + dlen).ok_or(VpnError::InvalidLength)?;
            let dom = String::from_utf8(dom_slice.to_vec()).map_err(|_| VpnError::InvalidInput)?;
            (Socks5Addr::Domain(dom), 5 + dlen)
        }
        0x04 => {
            if buf.len() < 22 {
                return Err(VpnError::InvalidLength);
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(buf.get(4..20).ok_or(VpnError::InvalidLength)?);
            (Socks5Addr::Ipv6(ip), 20usize)
        }
        _ => return Err(VpnError::InvalidInput),
    };
    let mut p_bytes = [0u8; 2];
    p_bytes.copy_from_slice(buf.get(off..off + 2).ok_or(VpnError::InvalidLength)?);
    let port = u16::from_be_bytes(p_bytes);
    Ok((Socks5ConnectReq { addr, port }, off + 2))
}

pub fn encode_socks5_reply(status: u8, bind_ip: [u8; 4], bind_port: u16) -> [u8; 10] {
    let pb = bind_port.to_be_bytes();
    [
        0x05, status, 0x00, 0x01, bind_ip[0], bind_ip[1], bind_ip[2], bind_ip[3], pb[0], pb[1],
    ]
}

/// Encodes an RFC 6455 binary WebSocket frame (opcode `0x02`, FIN set) for
/// `WSS :443` censorship-bypass transport.
pub fn encode_ws_binary_frame(payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x82);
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
    out
}

/// Decodes a single RFC 6455 WebSocket frame, returning `(opcode, payload, consumed)`.
pub fn decode_ws_frame(buf: &[u8]) -> Result<(u8, Vec<u8>, usize), VpnError> {
    if buf.len() < 2 {
        return Err(VpnError::InvalidLength);
    }
    let b0 = *buf.first().ok_or(VpnError::InvalidLength)?;
    let b1 = *buf.get(1).ok_or(VpnError::InvalidLength)?;
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    let len7 = b1 & 0x7f;
    let (plen, mut off) = if len7 <= 125 {
        (usize::from(len7), 2usize)
    } else if len7 == 126 {
        if buf.len() < 4 {
            return Err(VpnError::InvalidLength);
        }
        let mut a = [0u8; 2];
        a.copy_from_slice(buf.get(2..4).ok_or(VpnError::InvalidLength)?);
        (usize::from(u16::from_be_bytes(a)), 4usize)
    } else {
        if buf.len() < 10 {
            return Err(VpnError::InvalidLength);
        }
        let mut a = [0u8; 8];
        a.copy_from_slice(buf.get(2..10).ok_or(VpnError::InvalidLength)?);
        let n = u64::from_be_bytes(a);
        if n > 16 * 1024 * 1024 {
            return Err(VpnError::InvalidLength);
        }
        (n as usize, 10usize)
    };
    let mask = if masked {
        if buf.len() < off + 4 {
            return Err(VpnError::InvalidLength);
        }
        let mut m = [0u8; 4];
        m.copy_from_slice(buf.get(off..off + 4).ok_or(VpnError::InvalidLength)?);
        off += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < off + plen {
        return Err(VpnError::InvalidLength);
    }
    let raw = buf.get(off..off + plen).ok_or(VpnError::InvalidLength)?;
    let mut payload = raw.to_vec();
    if let Some(mk) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mk[i & 3];
        }
    }
    Ok((opcode, payload, off + plen))
}

pub fn build_wss_upgrade_request(host: &str, path: &str, key_b64: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\n\
Host: {host}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: {key_b64}\r\n\
Sec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Protocol: bvpn0001\r\n\r\n"
    )
}
