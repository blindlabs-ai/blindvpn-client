use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::sha256_hkdf::hmac_sha256;
use crate::{hex_encode, VpnError};

use super::consts::{
    DEFAULT_LIVE_RELAY_WSS_URL, MAX_OPS_HTTP_HEADER_BYTES, OPS_ATTEST_HEADER_NAME,
    OPS_INTERNAL_HOSTS, RELAY_BUF_SIZE, WS_OP_BINARY, WS_OP_CLOSE, WS_OP_CONT, WS_OP_PING,
    WS_OP_PONG,
};
use super::ws_frame::{
    compute_ws_accept, decode_connect_frame, map_io, parse_http_header, read_ws_frame_from_stream,
    send_ws_error_and_close, write_ws_binary_frame, write_ws_frame,
};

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

fn is_ops_internal_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.');
    OPS_INTERNAL_HOSTS
        .iter()
        .any(|h| clean.eq_ignore_ascii_case(h))
}

/// Returns `true` iff `(host, port)` names an internal BlindOps virtual host on port 80 or 8100.
pub fn is_ops_internal_target(host: &str, port: u16) -> bool {
    (port == 80 || port == 8100) && is_ops_internal_host(host)
}

/// SSRF-hardened egress target validator with optional fail-closed internal ops routing.
///
/// Only `(ops.blind.internal | ops.blind.localhost)` on port `80` or `8100` may map to
/// `ops_target` (which must itself be loopback). Any other port on those hosts or any
/// direct loopback/private/link-local target remains strictly blocked when `allow_loopback == false`.
pub fn validate_egress_target_with_ops(
    host: &str,
    port: u16,
    allow_loopback: bool,
    ops_target: Option<SocketAddr>,
) -> Result<SocketAddr, &'static str> {
    if is_ops_internal_target(host, port) {
        return ops_target
            .filter(|a| a.ip().is_loopback())
            .ok_or("ssrf_blocked_ops_unauthorized");
    }
    if is_ops_internal_host(host) {
        return Err("ssrf_blocked_ops_port");
    }
    validate_egress_target(host, port, allow_loopback)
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
    cli: TcpStream,
    req_headers: &str,
    initial_bytes: &[u8],
    allow_loopback: bool,
    counters: &RelayCounters,
) -> Result<(), VpnError> {
    serve_ws_relay_session_with_ops(cli, req_headers, initial_bytes, allow_loopback, None, counters)
}

/// Builds a signed `v1.<order_id>.<unix_ts>.<hmac_sha256_hex>` header value
/// authenticating the verified BlindVPN operator session to BlindOps on loopback.
pub fn build_ops_vpn_attest_value(order_id: &str, key: &[u8], unix_ts: u64) -> String {
    let msg = format!("v1:{order_id}:{unix_ts}");
    let mac = hex_encode(&hmac_sha256(key, msg.as_bytes()));
    format!("v1.{order_id}.{unix_ts}.{mac}")
}

/// Strips any client-supplied attestation, loopback-key, proxy, or keep-alive headers
/// from an HTTP/1.x request destined for internal BlindOps, then injects a freshly
/// signed `X-BlindVPN-Attest` header and `Connection: close`.
///
/// Returns `None` if the `\r\n\r\n` header boundary has not arrived yet.
pub fn inject_ops_vpn_attest_header(
    raw: &[u8],
    order_id: &str,
    key: &[u8],
    unix_ts: u64,
) -> Option<Vec<u8>> {
    let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..hdr_end]).ok()?;
    let body = &raw[hdr_end + 4..];
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut out = Vec::with_capacity(raw.len() + 192);
    out.extend_from_slice(req_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let drop_hdr = match line.split_once(':') {
            Some((name, _)) => {
                let n = name.trim();
                n.eq_ignore_ascii_case(OPS_ATTEST_HEADER_NAME)
                    || n.eq_ignore_ascii_case("X-Ops-Local-Key")
                    || n.eq_ignore_ascii_case("X-Forwarded-For")
                    || n.eq_ignore_ascii_case("X-Forwarded-Host")
                    || n.eq_ignore_ascii_case("X-Real-IP")
                    || n.eq_ignore_ascii_case("Forwarded")
                    || n.eq_ignore_ascii_case("CF-Connecting-IP")
                    || n.eq_ignore_ascii_case("Connection")
            }
            None => false,
        };
        if !drop_hdr {
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    let attest = build_ops_vpn_attest_value(order_id, key, unix_ts);
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(format!("{OPS_ATTEST_HEADER_NAME}: {attest}\r\n\r\n").as_bytes());
    out.extend_from_slice(body);
    Some(out)
}

/// Serves an authenticated RFC 6455 WebSocket relay session with optional internal ops routing.
pub fn serve_ws_relay_session_with_ops(
    cli: TcpStream,
    req_headers: &str,
    initial_bytes: &[u8],
    allow_loopback: bool,
    ops_target: Option<SocketAddr>,
    counters: &RelayCounters,
) -> Result<(), VpnError> {
    serve_ws_relay_session_with_ops_attest(
        cli,
        req_headers,
        initial_bytes,
        allow_loopback,
        ops_target,
        None,
        counters,
    )
}

/// Serves an authenticated RFC 6455 WebSocket relay session with optional internal
/// ops routing and HMAC-SHA256 `X-BlindVPN-Attest` operator attestation injection.
pub fn serve_ws_relay_session_with_ops_attest(
    mut cli: TcpStream,
    req_headers: &str,
    initial_bytes: &[u8],
    allow_loopback: bool,
    ops_target: Option<SocketAddr>,
    ops_attest: Option<(&str, &[u8])>,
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

    let target_addr = match validate_egress_target_with_ops(&host, port, allow_loopback, ops_target) {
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
    let ops_attest_active = if is_ops_internal_host(&host) {
        ops_attest.filter(|(oid, k)| !oid.is_empty() && !k.is_empty())
    } else {
        None
    };
    let mut ops_hdr_done = ops_attest_active.is_none();
    let mut ops_hdr_buf: Vec<u8> = Vec::new();
    loop {
        match read_ws_frame_from_stream(&mut cli_reader) {
            Ok(frame) => match frame.opcode {
                WS_OP_BINARY | WS_OP_CONT => {
                    if !frame.payload.is_empty() {
                        if !ops_hdr_done {
                            if ops_hdr_buf.len().saturating_add(frame.payload.len())
                                > MAX_OPS_HTTP_HEADER_BYTES
                            {
                                break;
                            }
                            ops_hdr_buf.extend_from_slice(&frame.payload);
                            if let Some((oid, key)) = ops_attest_active {
                                let now_unix = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                if let Some(rewritten) =
                                    inject_ops_vpn_attest_header(&ops_hdr_buf, oid, key, now_unix)
                                {
                                    if target_w.write_all(&rewritten).is_err()
                                        || target_w.flush().is_err()
                                    {
                                        break;
                                    }
                                    c2t_bytes =
                                        c2t_bytes.saturating_add(rewritten.len() as u64);
                                    ops_hdr_buf.clear();
                                    ops_hdr_done = true;
                                }
                            }
                        } else {
                            if target_w.write_all(&frame.payload).is_err()
                                || target_w.flush().is_err()
                            {
                                break;
                            }
                            c2t_bytes = c2t_bytes.saturating_add(frame.payload.len() as u64);
                        }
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
