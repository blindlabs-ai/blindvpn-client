#![forbid(unsafe_code)]

//! Production RFC 6455 WebSocket (`WSS :443`) BlindVPN egress relay,
//! SSRF-hardened target validator, and persistent multi-connection SOCKS5 -> WSS
//! client daemon (`0` external crates, `#![forbid(unsafe_code)]`).

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::sha256_hkdf::sha256;
use crate::socks5_wss::{
    classify_socks5_target, encode_socks5_method_ok, encode_socks5_reply, parse_socks5_connect,
    parse_socks5_greeting, Socks5TurboDecision,
};
use crate::VpnError;

pub const DEFAULT_LIVE_RELAY_WSS_URL: &str = "wss://blindvpn.lol/vpn/api/relay";
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const WS_MAX_FRAME_PAYLOAD: usize = 65_536;
pub const RELAY_BUF_SIZE: usize = 16_384;

pub const WS_OP_CONT: u8 = 0x00;
pub const WS_OP_TEXT: u8 = 0x01;
pub const WS_OP_BINARY: u8 = 0x02;
pub const WS_OP_CLOSE: u8 = 0x08;
pub const WS_OP_PING: u8 = 0x09;
pub const WS_OP_PONG: u8 = 0x0A;

static MASK_NONCE_CTR: AtomicU64 = AtomicU64::new(1);

fn map_io(e: io::Error) -> VpnError {
    VpnError::IoError(e.to_string())
}

/// Pure-Rust SHA-1 (RFC 3174), used solely for RFC 6455 `Sec-WebSocket-Accept`.
pub fn sha1(data: &[u8]) -> [u8; 20] {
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
    base64_encode(&sha1(&buf))
}

fn next_ws_nonce_16() -> [u8; 16] {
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

fn next_ws_mask() -> [u8; 4] {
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

fn check_ipv4_ssrf(v4: Ipv4Addr, allow_loopback: bool) -> Result<(), &'static str> {
    let o = v4.octets();
    if o[0] == 127 {
        if allow_loopback {
            return Ok(());
        }
        return Err("ssrf_blocked_loopback");
    }
    if o[0] == 0 {
        return Err("ssrf_blocked_unspecified");
    }
    if o[0] == 10 {
        return Err("ssrf_blocked_private");
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return Err("ssrf_blocked_private");
    }
    if o[0] == 192 && o[1] == 168 {
        return Err("ssrf_blocked_private");
    }
    if o[0] == 169 && o[1] == 254 {
        return Err("ssrf_blocked_link_local");
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return Err("ssrf_blocked_cgnat");
    }
    if v4.is_broadcast() {
        return Err("ssrf_blocked_broadcast");
    }
    if o[0] >= 224 {
        return Err("ssrf_blocked_multicast");
    }
    Ok(())
}

fn check_ipv6_ssrf(v6: Ipv6Addr, allow_loopback: bool) -> Result<(), &'static str> {
    if v6.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err("ssrf_blocked_loopback");
    }
    if v6.is_unspecified() {
        return Err("ssrf_blocked_unspecified");
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return check_ipv4_ssrf(v4, allow_loopback);
    }
    let segs = v6.segments();
    // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return check_ipv4_ssrf(v4, allow_loopback);
    }
    // NAT64 well-known prefix 64:ff9b::/96 wrapping embedded IPv4
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return check_ipv4_ssrf(v4, allow_loopback);
    }
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Err("ssrf_blocked_ula");
    }
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err("ssrf_blocked_link_local");
    }
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Err("ssrf_blocked_private");
    }
    if (segs[0] & 0xff00) == 0xff00 {
        return Err("ssrf_blocked_multicast");
    }
    Ok(())
}

fn check_ip_ssrf(ip: IpAddr, allow_loopback: bool) -> Result<(), &'static str> {
    match ip {
        IpAddr::V4(v4) => check_ipv4_ssrf(v4, allow_loopback),
        IpAddr::V6(v6) => check_ipv6_ssrf(v6, allow_loopback),
    }
}

/// SSRF-hardened egress target validator.
///
/// Always blocks port `0` and port `25` (SMTP). Resolves `(host, port)` and
/// checks EVERY resolved IP address against private, loopback, metadata,
/// CGNAT, multicast, broadcast, ULA, link-local, and IPv4-mapped IPv6 ranges.
pub fn validate_egress_target(
    host: &str,
    port: u16,
    allow_loopback: bool,
) -> Result<SocketAddr, &'static str> {
    if port == 0 {
        return Err("blocked_port_zero");
    }
    if port == 25 {
        return Err("blocked_port_smtp");
    }
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err("invalid_host");
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    let addrs: Vec<SocketAddr> = if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        (unbracketed, port)
            .to_socket_addrs()
            .map_err(|_| "dns_resolution_failed")?
            .collect()
    };

    if addrs.is_empty() {
        return Err("dns_resolution_failed");
    }

    for addr in &addrs {
        check_ip_ssrf(addr.ip(), allow_loopback)?;
    }

    let chosen = addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .unwrap_or(addrs[0]);
    Ok(chosen)
}

#[derive(Debug, Default)]
pub struct RelayCounters {
    pub sessions_total: AtomicU64,
    pub active_tunnels: AtomicU64,
    pub bytes_relayed: AtomicU64,
    pub ssrf_blocked: AtomicU64,
}

impl RelayCounters {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"wss_endpoint\":\"{DEFAULT_LIVE_RELAY_WSS_URL}\",\"sessions_total\":{},\"active_tunnels\":{},\"bytes_relayed\":{},\"ssrf_blocked\":{}}}",
            self.sessions_total.load(Ordering::Relaxed),
            self.active_tunnels.load(Ordering::Relaxed),
            self.bytes_relayed.load(Ordering::Relaxed),
            self.ssrf_blocked.load(Ordering::Relaxed),
        )
    }
}

struct ActiveTunnelGuard<'a>(&'a RelayCounters);

impl Drop for ActiveTunnelGuard<'_> {
    fn drop(&mut self) {
        self.0.active_tunnels.fetch_sub(1, Ordering::Relaxed);
    }
}

struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R: Read> PrefixedReader<R> {
    fn new(prefix: &[u8], inner: R) -> Self {
        Self {
            prefix: prefix.to_vec(),
            pos: 0,
            inner,
        }
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let avail = self.prefix.len() - self.pos;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

fn parse_http_header<'a>(req: &'a str, name: &str) -> Option<&'a str> {
    for line in req.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn encode_connect_frame(host: &str, port: u16) -> Result<Vec<u8>, VpnError> {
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

fn decode_connect_frame(payload: &[u8]) -> Result<(String, u16), &'static str> {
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

fn send_ws_error_and_close<W: Write>(w: &mut W, err_msg: &str) {
    let mut err_payload = Vec::with_capacity(1 + err_msg.len().min(200));
    err_payload.push(0x01);
    let trimmed = err_msg.as_bytes();
    let take_n = trimmed.len().min(200);
    err_payload.extend_from_slice(&trimmed[..take_n]);
    let _ = write_ws_binary_frame(w, &err_payload, None);
    let _ = write_ws_frame(w, WS_OP_CLOSE, &[], None);
}

/// Serves an authenticated RFC 6455 WebSocket relay session over `cli`.
pub fn serve_ws_relay_session(
    cli: TcpStream,
    req_headers: &str,
    allow_loopback: bool,
    counters: &RelayCounters,
) -> Result<(), VpnError> {
    serve_ws_relay_session_with_prefix(cli, req_headers, &[], allow_loopback, counters)
}

/// Serves an authenticated RFC 6455 WebSocket relay session, consuming any
/// `initial_bytes` already buffered after the HTTP `\r\n\r\n` header boundary.
pub fn serve_ws_relay_session_with_prefix(
    mut cli: TcpStream,
    req_headers: &str,
    initial_bytes: &[u8],
    allow_loopback: bool,
    counters: &RelayCounters,
) -> Result<(), VpnError> {
    let upgrade_ok = parse_http_header(req_headers, "Upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let ws_key = parse_http_header(req_headers, "Sec-WebSocket-Key")
        .map(str::trim)
        .filter(|k| !k.is_empty() && k.len() <= 128);

    let Some(key) = ws_key.filter(|_| upgrade_ok) else {
        let body = b"{\"ok\":false,\"error\":\"invalid_websocket_upgrade\"}";
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = cli.write_all(resp.as_bytes());
        let _ = cli.write_all(body);
        let _ = cli.flush();
        return Err(VpnError::InvalidInput);
    };

    let accept = compute_ws_accept(key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    cli.write_all(resp.as_bytes()).map_err(map_io)?;
    cli.flush().map_err(map_io)?;
    let _ = cli.set_nodelay(true);
    let _ = cli.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = cli.set_write_timeout(Some(Duration::from_secs(30)));

    counters.sessions_total.fetch_add(1, Ordering::Relaxed);
    counters.active_tunnels.fetch_add(1, Ordering::Relaxed);
    let _active_guard = ActiveTunnelGuard(counters);

    let cli_write_raw = cli.try_clone().map_err(map_io)?;
    let mut cli_reader = PrefixedReader::new(initial_bytes, cli);
    let mut cli_writer_direct = cli_write_raw;

    let connect_payload = loop {
        let frame = read_ws_frame_from_stream(&mut cli_reader)?;
        match frame.opcode {
            WS_OP_BINARY => break frame.payload,
            WS_OP_PING => {
                let echo = &frame.payload[..frame.payload.len().min(125)];
                write_ws_frame(&mut cli_writer_direct, WS_OP_PONG, echo, None)?;
            }
            WS_OP_PONG => {}
            WS_OP_CLOSE => {
                let _ = write_ws_frame(&mut cli_writer_direct, WS_OP_CLOSE, &[], None);
                return Ok(());
            }
            _ => {
                send_ws_error_and_close(&mut cli_writer_direct, "expected_binary_connect");
                return Err(VpnError::InvalidInput);
            }
        }
    };

    let (host, port) = match decode_connect_frame(&connect_payload) {
        Ok(hp) => hp,
        Err(reason) => {
            send_ws_error_and_close(&mut cli_writer_direct, reason);
            return Err(VpnError::InvalidInput);
        }
    };

    let target_addr = match validate_egress_target(&host, port, allow_loopback) {
        Ok(addr) => addr,
        Err(reason) => {
            counters.ssrf_blocked.fetch_add(1, Ordering::Relaxed);
            send_ws_error_and_close(&mut cli_writer_direct, reason);
            return Err(VpnError::InvalidInput);
        }
    };

    let target = match TcpStream::connect_timeout(&target_addr, Duration::from_secs(8)) {
        Ok(t) => t,
        Err(e) => {
            let msg = format!("connect_failed:{e}");
            send_ws_error_and_close(&mut cli_writer_direct, &msg);
            return Err(VpnError::IoError(e.to_string()));
        }
    };
    let _ = target.set_nodelay(true);
    let _ = target.set_write_timeout(Some(Duration::from_secs(30)));

    write_ws_binary_frame(&mut cli_writer_direct, &[0x00], None)?;

    let _ = cli_reader.inner.set_read_timeout(None);
    let cli_writer = Arc::new(Mutex::new(cli_writer_direct));
    let cli_writer_t2c = Arc::clone(&cli_writer);

    let mut target_r = target.try_clone().map_err(map_io)?;
    let mut target_w = target;

    // Pump 1: target TCP -> client WS binary frames
    let bytes_ref_ptr = Arc::new(AtomicU64::new(0));
    let bytes_t2c = Arc::clone(&bytes_ref_ptr);
    let t2c_handle = std::thread::spawn(move || {
        let mut buf = [0u8; RELAY_BUF_SIZE];
        loop {
            match target_r.read(&mut buf) {
                Ok(0) => {
                    if let Ok(mut w) = cli_writer_t2c.lock() {
                        let _ = write_ws_frame(&mut *w, WS_OP_CLOSE, &[], None);
                        let _ = w.shutdown(Shutdown::Both);
                    }
                    break;
                }
                Ok(n) => {
                    let write_ok = if let Ok(mut w) = cli_writer_t2c.lock() {
                        write_ws_binary_frame(&mut *w, &buf[..n], None).is_ok()
                    } else {
                        false
                    };
                    if !write_ok {
                        let _ = target_r.shutdown(Shutdown::Both);
                        break;
                    }
                    bytes_t2c.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(_) => {
                    if let Ok(mut w) = cli_writer_t2c.lock() {
                        let _ = write_ws_frame(&mut *w, WS_OP_CLOSE, &[], None);
                        let _ = w.shutdown(Shutdown::Both);
                    }
                    break;
                }
            }
        }
    });

    // Pump 2: client WS binary frames -> target TCP
    let mut c2t_bytes = 0u64;
    let mut clean_close = false;
    loop {
        match read_ws_frame_from_stream(&mut cli_reader) {
            Ok(frame) => match frame.opcode {
                WS_OP_BINARY | WS_OP_CONT => {
                    if !frame.payload.is_empty() {
                        if target_w.write_all(&frame.payload).is_err()
                            || target_w.flush().is_err()
                        {
                            break;
                        }
                        c2t_bytes = c2t_bytes.saturating_add(frame.payload.len() as u64);
                    }
                }
                WS_OP_PING => {
                    let echo = &frame.payload[..frame.payload.len().min(125)];
                    if let Ok(mut w) = cli_writer.lock() {
                        if write_ws_frame(&mut *w, WS_OP_PONG, echo, None).is_err() {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                WS_OP_PONG => {}
                WS_OP_CLOSE => {
                    clean_close = true;
                    break;
                }
                _ => break,
            },
            Err(_) => break,
        }
    }

    if clean_close {
        let _ = target_w.shutdown(Shutdown::Write);
    } else {
        let _ = target_w.shutdown(Shutdown::Both);
    }

    let _ = t2c_handle.join();
    let _ = target_w.shutdown(Shutdown::Both);
    if let Ok(w) = cli_writer.lock() {
        let _ = w.shutdown(Shutdown::Both);
    }

    let total_bytes = c2t_bytes.saturating_add(bytes_ref_ptr.load(Ordering::Relaxed));
    counters.bytes_relayed.fetch_add(total_bytes, Ordering::Relaxed);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEndpoint {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_relay_url(url: &str) -> Result<RelayEndpoint, VpnError> {
    let trimmed = url.trim();
    let (tls, rest, default_port) = if let Some(r) = trimmed.strip_prefix("wss://") {
        (true, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        (false, r, 80u16)
    } else {
        return Err(VpnError::InvalidInput);
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/vpn/api/relay"),
    };
    if authority.is_empty()
        || authority.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(VpnError::InvalidInput);
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket.find(']').ok_or(VpnError::InvalidInput)?;
        let h = &after_bracket[..end];
        let tail = &after_bracket[end + 1..];
        let p = if tail.is_empty() {
            default_port
        } else if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| VpnError::InvalidInput)?
        } else {
            return Err(VpnError::InvalidInput);
        };
        (h.to_owned(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| VpnError::InvalidInput)?;
        (h.to_owned(), p)
    } else {
        (authority.to_owned(), default_port)
    };

    if host.is_empty() || host.starts_with('-') || port == 0 {
        return Err(VpnError::InvalidInput);
    }

    Ok(RelayEndpoint {
        tls,
        host,
        port,
        path: path.to_owned(),
    })
}

struct RelayTransport {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    tcp_shutdown: Option<TcpStream>,
    openssl_child: Option<Arc<Mutex<Child>>>,
}

impl RelayTransport {
    fn connect(ep: &RelayEndpoint) -> Result<Self, VpnError> {
        if ep.tls {
            let connect_arg = if ep.host.contains(':') {
                format!("[{}]:{}", ep.host, ep.port)
            } else {
                format!("{}:{}", ep.host, ep.port)
            };
            let mut child = Command::new("openssl")
                .args([
                    "s_client",
                    "-quiet",
                    "-nocommands",
                    "-verify_return_error",
                    "-servername",
                    &ep.host,
                    "-connect",
                    &connect_arg,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(map_io)?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| VpnError::IoError("openssl_stdin_unavailable".to_owned()))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| VpnError::IoError("openssl_stdout_unavailable".to_owned()))?;
            Ok(Self {
                reader: Box::new(stdout),
                writer: Box::new(stdin),
                tcp_shutdown: None,
                openssl_child: Some(Arc::new(Mutex::new(child))),
            })
        } else {
            let addrs: Vec<SocketAddr> = (ep.host.as_str(), ep.port)
                .to_socket_addrs()
                .map_err(map_io)?
                .collect();
            let addr = addrs
                .first()
                .copied()
                .ok_or_else(|| VpnError::IoError("relay_dns_empty".to_owned()))?;
            let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(8)).map_err(map_io)?;
            let _ = stream.set_nodelay(true);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
            let writer_stream = stream.try_clone().map_err(map_io)?;
            let shutdown_stream = stream.try_clone().map_err(map_io)?;
            Ok(Self {
                reader: Box::new(stream),
                writer: Box::new(writer_stream),
                tcp_shutdown: Some(shutdown_stream),
                openssl_child: None,
            })
        }
    }
}

struct ChildReaper(Option<Arc<Mutex<Child>>>);

impl Drop for ChildReaper {
    fn drop(&mut self) {
        if let Some(child_arc) = self.0.take() {
            if let Ok(mut child) = child_arc.lock() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn read_http_response_head_exact<R: Read>(r: &mut R) -> Result<String, VpnError> {
    let mut raw = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while raw.len() < 8192 {
        r.read_exact(&mut byte).map_err(map_io)?;
        raw.push(byte[0]);
        if raw.len() >= 4 && &raw[raw.len() - 4..] == b"\r\n\r\n" {
            return Ok(String::from_utf8_lossy(&raw[..raw.len() - 4]).into_owned());
        }
    }
    Err(VpnError::InvalidLength)
}

fn read_socks5_greeting_exact(cli: &mut TcpStream) -> Result<bool, VpnError> {
    let mut hdr = [0u8; 2];
    cli.read_exact(&mut hdr).map_err(map_io)?;
    let n = usize::from(hdr[1]);
    if hdr[0] != 0x05 || n == 0 {
        return Err(VpnError::InvalidInput);
    }
    let mut full = vec![0u8; 2 + n];
    full[0] = hdr[0];
    full[1] = hdr[1];
    cli.read_exact(&mut full[2..]).map_err(map_io)?;
    parse_socks5_greeting(&full)
}

fn read_socks5_connect_exact(cli: &mut TcpStream) -> Result<crate::socks5_wss::Socks5ConnectReq, VpnError> {
    let mut hdr = [0u8; 4];
    cli.read_exact(&mut hdr).map_err(map_io)?;
    let mut full = Vec::with_capacity(264);
    full.extend_from_slice(&hdr);
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            cli.read_exact(&mut rest).map_err(map_io)?;
            full.extend_from_slice(&rest);
        }
        0x03 => {
            let mut lb = [0u8; 1];
            cli.read_exact(&mut lb).map_err(map_io)?;
            let dlen = usize::from(lb[0]);
            if dlen == 0 {
                return Err(VpnError::InvalidLength);
            }
            full.push(lb[0]);
            let mut rest = vec![0u8; dlen + 2];
            cli.read_exact(&mut rest).map_err(map_io)?;
            full.extend_from_slice(&rest);
        }
        0x04 => {
            let mut rest = [0u8; 18];
            cli.read_exact(&mut rest).map_err(map_io)?;
            full.extend_from_slice(&rest);
        }
        _ => return Err(VpnError::InvalidInput),
    }
    let (req, _) = parse_socks5_connect(&full)?;
    Ok(req)
}

enum RelayOpenError {
    ConnectFailed(VpnError),
    AuthFailed,
    HandshakeFailed,
    Rejected(String),
    Io(VpnError),
}

impl RelayOpenError {
    fn into_vpn_error(self) -> VpnError {
        match self {
            Self::ConnectFailed(e) | Self::Io(e) => e,
            Self::AuthFailed => VpnError::AuthFailed,
            Self::HandshakeFailed => VpnError::HandshakeFailed,
            Self::Rejected(err_txt) => VpnError::IoError(format!("relay_rejected:{err_txt}")),
        }
    }
}

struct OpenedWssTunnel {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    tcp_shutdown: Option<TcpStream>,
    openssl_child: Option<Arc<Mutex<Child>>>,
}

fn open_wss_relay_tunnel(
    endpoint: &RelayEndpoint,
    blindpass: &str,
    target_host: &str,
    target_port: u16,
) -> Result<OpenedWssTunnel, RelayOpenError> {
    let clean_pass = blindpass.trim();
    if clean_pass.is_empty() || clean_pass.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(RelayOpenError::AuthFailed);
    }

    let transport = RelayTransport::connect(endpoint).map_err(RelayOpenError::ConnectFailed)?;
    let RelayTransport {
        mut reader,
        mut writer,
        tcp_shutdown,
        openssl_child,
    } = transport;
    let mut reaper = ChildReaper(openssl_child);

    let ws_key = base64_encode(&next_ws_nonce_16());
    let expected_accept = compute_ws_accept(&ws_key);
    let host_hdr = if (endpoint.tls && endpoint.port == 443) || (!endpoint.tls && endpoint.port == 80) {
        endpoint.host.clone()
    } else if endpoint.host.contains(':') {
        format!("[{}]:{}", endpoint.host, endpoint.port)
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let upgrade_req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nX-BlindPass: {clean_pass}\r\n\r\n",
        endpoint.path
    );
    if writer.write_all(upgrade_req.as_bytes()).is_err() || writer.flush().is_err() {
        return Err(RelayOpenError::Io(VpnError::IoError(
            "relay_upgrade_write_failed".to_owned(),
        )));
    }

    let resp_head = read_http_response_head_exact(&mut reader).map_err(RelayOpenError::Io)?;
    let first_line = resp_head.lines().next().unwrap_or("");
    let status_101 = first_line.starts_with("HTTP/1.1 101") || first_line.starts_with("HTTP/1.0 101");
    let accept_ok = parse_http_header(&resp_head, "Sec-WebSocket-Accept")
        .is_some_and(|v| v.trim() == expected_accept);
    if !status_101 || !accept_ok {
        return Err(RelayOpenError::AuthFailed);
    }

    let connect_payload = encode_connect_frame(target_host, target_port).map_err(RelayOpenError::Io)?;
    write_ws_binary_frame(&mut writer, &connect_payload, Some(next_ws_mask()))
        .map_err(RelayOpenError::Io)?;

    let status_frame = loop {
        let frame = read_ws_frame_from_stream(&mut reader).map_err(RelayOpenError::Io)?;
        match frame.opcode {
            WS_OP_BINARY => break frame.payload,
            WS_OP_PING => {
                let echo = &frame.payload[..frame.payload.len().min(125)];
                write_ws_frame(&mut writer, WS_OP_PONG, echo, Some(next_ws_mask()))
                    .map_err(RelayOpenError::Io)?;
            }
            WS_OP_PONG => {}
            _ => return Err(RelayOpenError::HandshakeFailed),
        }
    };

    if status_frame.first().copied() != Some(0x00) {
        let err_txt = status_frame
            .get(1..)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        return Err(RelayOpenError::Rejected(err_txt));
    }

    Ok(OpenedWssTunnel {
        reader,
        writer,
        tcp_shutdown,
        openssl_child: reaper.0.take(),
    })
}

fn pump_tcp_and_ws(cli: TcpStream, tunnel: OpenedWssTunnel) -> Result<(), VpnError> {
    let OpenedWssTunnel {
        mut reader,
        writer,
        tcp_shutdown,
        openssl_child,
    } = tunnel;
    let reaper = ChildReaper(openssl_child);
    let _ = cli.set_read_timeout(None);

    let mut cli_w = cli.try_clone().map_err(map_io)?;
    let mut cli_r = cli;
    let relay_writer = Arc::new(Mutex::new(writer));
    let relay_writer_r2c = Arc::clone(&relay_writer);

    // Pump A: WS relay -> local TCP client
    let r2c_handle = std::thread::spawn(move || {
        loop {
            match read_ws_frame_from_stream(&mut reader) {
                Ok(frame) => match frame.opcode {
                    WS_OP_BINARY | WS_OP_CONT => {
                        if !frame.payload.is_empty()
                            && (cli_w.write_all(&frame.payload).is_err() || cli_w.flush().is_err())
                        {
                            break;
                        }
                    }
                    WS_OP_PING => {
                        let echo = &frame.payload[..frame.payload.len().min(125)];
                        if let Ok(mut w) = relay_writer_r2c.lock() {
                            if write_ws_frame(&mut *w, WS_OP_PONG, echo, Some(next_ws_mask())).is_err() {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    WS_OP_PONG => {}
                    WS_OP_CLOSE => break,
                    _ => break,
                },
                Err(_) => break,
            }
        }
        let _ = cli_w.flush();
        let _ = cli_w.shutdown(Shutdown::Both);
    });

    // Pump B: local TCP client -> WS relay
    let mut buf = [0u8; RELAY_BUF_SIZE];
    loop {
        match cli_r.read(&mut buf) {
            Ok(0) => {
                if let Ok(mut w) = relay_writer.lock() {
                    let _ = write_ws_frame(&mut *w, WS_OP_CLOSE, &[], Some(next_ws_mask()));
                }
                break;
            }
            Ok(n) => {
                let ok = if let Ok(mut w) = relay_writer.lock() {
                    write_ws_binary_frame(&mut *w, &buf[..n], Some(next_ws_mask())).is_ok()
                } else {
                    false
                };
                if !ok {
                    break;
                }
            }
            Err(_) => {
                if let Ok(mut w) = relay_writer.lock() {
                    let _ = write_ws_frame(&mut *w, WS_OP_CLOSE, &[], Some(next_ws_mask()));
                }
                if let Some(ref s) = tcp_shutdown {
                    let _ = s.shutdown(Shutdown::Both);
                }
                break;
            }
        }
    }

    let _ = r2c_handle.join();
    if let Some(ref s) = tcp_shutdown {
        let _ = s.shutdown(Shutdown::Both);
    }
    let _ = cli_r.shutdown(Shutdown::Both);
    drop(reaper);
    Ok(())
}

fn handle_socks5_wss_client(
    mut cli: TcpStream,
    endpoint: &RelayEndpoint,
    blindpass: &str,
) -> Result<(), VpnError> {
    let _ = cli.set_nodelay(true);
    let _ = cli.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = cli.set_write_timeout(Some(Duration::from_secs(30)));

    if !read_socks5_greeting_exact(&mut cli)? {
        let _ = cli.write_all(&[0x05, 0xff]);
        let _ = cli.flush();
        return Err(VpnError::InvalidInput);
    }
    cli.write_all(&encode_socks5_method_ok()).map_err(map_io)?;
    cli.flush().map_err(map_io)?;

    let req = match read_socks5_connect_exact(&mut cli) {
        Ok(r) => r,
        Err(e) => {
            let _ = cli.write_all(&encode_socks5_reply(0x07, [0, 0, 0, 0], 0));
            let _ = cli.flush();
            return Err(e);
        }
    };

    if classify_socks5_target(&req.addr) == Socks5TurboDecision::SinkholeTracker {
        cli.write_all(&encode_socks5_reply(0x02, [0, 0, 0, 0], 0))
            .map_err(map_io)?;
        let _ = cli.flush();
        return Ok(());
    }

    let target_host = req.addr.to_host_string();
    let tunnel = match open_wss_relay_tunnel(endpoint, blindpass, &target_host, req.port) {
        Ok(t) => t,
        Err(err) => {
            let rep = match &err {
                RelayOpenError::ConnectFailed(_) => 0x04u8,
                RelayOpenError::Rejected(msg)
                    if msg.starts_with("ssrf_blocked") || msg.starts_with("blocked_port") =>
                {
                    0x02u8
                }
                RelayOpenError::Rejected(_) => 0x05u8,
                RelayOpenError::AuthFailed
                | RelayOpenError::HandshakeFailed
                | RelayOpenError::Io(_) => 0x01u8,
            };
            let _ = cli.write_all(&encode_socks5_reply(rep, [0, 0, 0, 0], 0));
            let _ = cli.flush();
            return Err(err.into_vpn_error());
        }
    };

    cli.write_all(&encode_socks5_reply(0x00, [127, 0, 0, 1], 0))
        .map_err(map_io)?;
    cli.flush().map_err(map_io)?;

    pump_tcp_and_ws(cli, tunnel)
}

fn handle_tcp_wss_forward_client(
    cli: TcpStream,
    endpoint: &RelayEndpoint,
    blindpass: &str,
    target_host: &str,
    target_port: u16,
) -> Result<(), VpnError> {
    let _ = cli.set_nodelay(true);
    let _ = cli.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = cli.set_write_timeout(Some(Duration::from_secs(30)));

    let tunnel = match open_wss_relay_tunnel(endpoint, blindpass, target_host, target_port) {
        Ok(t) => t,
        Err(err) => {
            let _ = cli.shutdown(Shutdown::Both);
            return Err(err.into_vpn_error());
        }
    };
    pump_tcp_and_ws(cli, tunnel)
}

/// Persistent multi-connection local TCP -> WSS forwarder listener loop.
/// Forwards every accepted loopback TCP stream to `(target_host, target_port)` via `endpoint`.
pub fn serve_tcp_wss_forward_listener(
    listener: TcpListener,
    endpoint: RelayEndpoint,
    blindpass: String,
    target_host: String,
    target_port: u16,
    stop: Arc<AtomicBool>,
) -> Result<(), VpnError> {
    let clean_pass = blindpass.trim().to_owned();
    if clean_pass.is_empty() || clean_pass.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(VpnError::AuthFailed);
    }
    let clean_host = target_host.trim().to_owned();
    if clean_host.is_empty() || clean_host.len() > 255 || target_port == 0 {
        return Err(VpnError::InvalidInput);
    }
    let ep_arc = Arc::new(endpoint);
    let pass_arc = Arc::new(clean_pass);
    let host_arc = Arc::new(clean_host);
    listener.set_nonblocking(true).map_err(map_io)?;

    let mut idle_ticks = 0u32;
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((cli, _)) => {
                idle_ticks = 0;
                let _ = cli.set_nonblocking(false);
                let ep = Arc::clone(&ep_arc);
                let bp = Arc::clone(&pass_arc);
                let th = Arc::clone(&host_arc);
                let _ = std::thread::spawn(move || {
                    let _ = handle_tcp_wss_forward_client(cli, &ep, &bp, &th, target_port);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                idle_ticks = idle_ticks.saturating_add(1);
                let sleep_ms = if idle_ticks <= 8 {
                    5
                } else if idle_ticks <= 24 {
                    25
                } else {
                    100
                };
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
            Err(e) => return Err(map_io(e)),
        }
    }
    Ok(())
}

/// Persistent multi-connection local TCP -> WSS forwarder daemon bound to loopback `bind_addr`.
pub fn serve_tcp_wss_forward_daemon(
    bind_addr: &str,
    relay_url: &str,
    blindpass: &str,
    target_host: &str,
    target_port: u16,
) -> Result<(), VpnError> {
    let bind_sa: SocketAddr = bind_addr
        .trim()
        .parse()
        .map_err(|_| VpnError::InvalidInput)?;
    if !bind_sa.ip().is_loopback() {
        return Err(VpnError::InvalidInput);
    }
    let endpoint = parse_relay_url(relay_url)?;
    let listener = TcpListener::bind(bind_sa).map_err(map_io)?;
    serve_tcp_wss_forward_listener(
        listener,
        endpoint,
        blindpass.to_owned(),
        target_host.to_owned(),
        target_port,
        Arc::new(AtomicBool::new(false)),
    )
}

/// Persistent multi-connection SOCKS5 -> WSS listener loop.
/// Spawns one thread per incoming SOCKS5 connection and runs until `stop_flag` is set.
pub fn serve_socks5_wss_listener(
    listener: &TcpListener,
    relay_url: &str,
    blindpass: &str,
    stop_flag: Option<Arc<AtomicBool>>,
) -> Result<(), VpnError> {
    let endpoint = Arc::new(parse_relay_url(relay_url)?);
    let pass = Arc::new(blindpass.trim().to_owned());
    if pass.is_empty() {
        return Err(VpnError::AuthFailed);
    }
    let stop = stop_flag.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    listener.set_nonblocking(true).map_err(map_io)?;

    let mut idle_ticks = 0u32;
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((cli, _)) => {
                idle_ticks = 0;
                let _ = cli.set_nonblocking(false);
                let ep = Arc::clone(&endpoint);
                let bp = Arc::clone(&pass);
                let _ = std::thread::spawn(move || {
                    let _ = handle_socks5_wss_client(cli, &ep, &bp);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                idle_ticks = idle_ticks.saturating_add(1);
                let sleep_ms = if idle_ticks <= 8 {
                    5
                } else if idle_ticks <= 24 {
                    25
                } else {
                    100
                };
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
            Err(e) => return Err(map_io(e)),
        }
    }
    Ok(())
}

/// Persistent multi-connection SOCKS5 -> WSS daemon bound to `bind_addr`.
pub fn serve_socks5_wss_daemon(
    bind_addr: &str,
    relay_url: &str,
    blindpass: &str,
) -> Result<(), VpnError> {
    let listener = TcpListener::bind(bind_addr).map_err(map_io)?;
    serve_socks5_wss_listener(&listener, relay_url, blindpass, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex_encode;
    use std::io::Cursor;

    #[test]
    fn rfc3174_sha1_and_rfc6455_accept_key_match_exact_vectors() {
        assert_eq!(hex_encode(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex_encode(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_ne!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQA=")
        );
    }

    #[test]
    fn streaming_ws_frames_roundtrip_small_medium_64k_and_control_opcodes() {
        let payloads = [
            Vec::new(),
            b"hello-blindvpn".to_vec(),
            vec![0x5Au8; 1024],
            vec![0xA5u8; WS_MAX_FRAME_PAYLOAD],
        ];
        for (idx, p) in payloads.iter().enumerate() {
            let mut wire = Vec::new();
            let mask = if idx % 2 == 0 { Some([0x12, 0x34, 0x56, 0x78]) } else { None };
            write_ws_binary_frame(&mut wire, p, mask).expect("write binary ws frame");
            let mut cur = Cursor::new(wire);
            let got = read_ws_frame_from_stream(&mut cur).expect("read binary ws frame");
            assert!(got.fin);
            assert_eq!(got.opcode, WS_OP_BINARY);
            assert_eq!(got.payload, *p);
        }

        let mut ctl = Vec::new();
        write_ws_frame(&mut ctl, WS_OP_PING, b"ping-1", Some([1, 2, 3, 4])).expect("write ping");
        write_ws_frame(&mut ctl, WS_OP_PONG, b"ping-1", None).expect("write pong");
        write_ws_frame(&mut ctl, WS_OP_CLOSE, &[], Some([9, 8, 7, 6])).expect("write close");
        let mut cur = Cursor::new(ctl);
        let f1 = read_ws_frame_from_stream(&mut cur).expect("read ping");
        let f2 = read_ws_frame_from_stream(&mut cur).expect("read pong");
        let f3 = read_ws_frame_from_stream(&mut cur).expect("read close");
        assert_eq!((f1.opcode, f1.payload.as_slice()), (WS_OP_PING, b"ping-1".as_slice()));
        assert_eq!((f2.opcode, f2.payload.as_slice()), (WS_OP_PONG, b"ping-1".as_slice()));
        assert_eq!(f3.opcode, WS_OP_CLOSE);

        let oversized = vec![0u8; WS_MAX_FRAME_PAYLOAD + 1];
        let mut sink = Vec::new();
        assert_eq!(
            write_ws_binary_frame(&mut sink, &oversized, None),
            Err(VpnError::InvalidLength)
        );
    }

    #[test]
    fn ssrf_validator_blocks_all_private_metadata_smtp_and_mapped_ipv6_ranges() {
        let blocked = [
            ("127.0.0.1", 80, false),
            ("127.255.255.254", 443, false),
            ("10.0.0.1", 443, false),
            ("172.16.0.1", 443, false),
            ("172.31.255.254", 443, false),
            ("192.168.1.1", 443, false),
            ("169.254.169.254", 80, false),
            ("100.64.0.1", 443, false),
            ("100.127.255.254", 443, false),
            ("0.0.0.0", 443, false),
            ("224.0.0.1", 443, false),
            ("255.255.255.255", 443, false),
            ("::1", 443, false),
            ("::", 443, false),
            ("fc00::1", 443, false),
            ("fd12:3456::1", 443, false),
            ("fe80::1", 443, false),
            ("ff02::1", 443, false),
            ("::ffff:127.0.0.1", 80, false),
            ("::ffff:169.254.169.254", 80, false),
            ("::ffff:10.0.0.1", 443, false),
            ("1.1.1.1", 25, false),
            ("1.1.1.1", 0, false),
            ("127.0.0.1", 25, true),
            ("127.0.0.1", 0, true),
        ];
        for (host, port, allow_lo) in blocked {
            assert!(
                validate_egress_target(host, port, allow_lo).is_err(),
                "expected SSRF block for ({host}, {port}, allow_lo={allow_lo})"
            );
        }

        let public_ok = validate_egress_target("1.1.1.1", 443, false);
        assert_eq!(public_ok, Ok(SocketAddr::from(([1, 1, 1, 1], 443))));
        let lo_ok = validate_egress_target("127.0.0.1", 8080, true);
        assert_eq!(lo_ok, Ok(SocketAddr::from(([127, 0, 0, 1], 8080))));
        assert_ne!(
            validate_egress_target("127.0.0.1", 80, false).is_ok(),
            public_ok.is_ok()
        );
    }

    #[test]
    fn relay_url_parser_supports_wss_ws_default_ports_and_rejects_bad_schemes() {
        let ep1 = parse_relay_url("wss://blindvpn.lol/vpn/api/relay").expect("wss url");
        assert_eq!(
            ep1,
            RelayEndpoint {
                tls: true,
                host: "blindvpn.lol".to_owned(),
                port: 443,
                path: "/vpn/api/relay".to_owned(),
            }
        );
        let ep2 = parse_relay_url("ws://127.0.0.1:8099/vpn/api/relay").expect("ws url");
        assert!(!ep2.tls);
        assert_eq!(ep2.host, "127.0.0.1");
        assert_eq!(ep2.port, 8099);
        assert_eq!(ep2.path, "/vpn/api/relay");

        assert!(parse_relay_url("https://blindvpn.lol/vpn/api/relay").is_err());
        assert!(parse_relay_url("wss://-evil-flag/vpn/api/relay").is_err());
        assert!(parse_relay_url("ws://127.0.0.1:0/vpn/api/relay").is_err());
    }
}
