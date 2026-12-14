#![forbid(unsafe_code)]

//! Authenticated `BVPN0001` Layer-3 UDP TUN wire framing and safe packet I/O boundary.
//!
//! Pure 7-bit ASCII, zero external crates, `#![forbid(unsafe_code)]`, `wasm32`-clean.

use crate::handshake::{HandshakeInitMsg, HandshakeRespMsg};
use crate::wire_packet::{
    open_wire_packet, open_wire_packet_into, seal_wire_packet, ReplayWindow1024, ReplayWindow64,
    WireHeader, WirePacket, MSG_DATA, MSG_HANDSHAKE_INIT, MSG_HANDSHAKE_RESP, MSG_KEEPALIVE,
    WIRE_HEADER_LEN,
};
use crate::{BVPN_MAGIC, VpnError};

/// Default UDP port for BlindVPN Layer-3 tunnel transport.
pub const DEFAULT_L3_UDP_PORT: u16 = 51820;

/// Default Layer-3 TUN MTU (leaves headroom for 20B IP + 8B UDP + 44B BVPN overhead <= 1492B).
pub const DEFAULT_L3_MTU: u16 = 1420;

/// Default Linux TUN device name.
pub const DEFAULT_TUN_IFACE: &str = "bvpn0";

/// Default server-side TUN gateway IPv4 address (`10.66.0.1`).
pub const DEFAULT_SERVER_TUN_IPV4: [u8; 4] = [10, 66, 0, 1];

/// Default server-side TUN gateway IPv6 address (`fd66:b11d::1`).
pub const DEFAULT_SERVER_TUN_IPV6: [u8; 16] =
    [0xfd, 0x66, 0xb1, 0x1d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// Default client DNS resolver IPv4 address inside the tunnel (`10.66.0.1`).
pub const DEFAULT_CLIENT_DNS_IPV4: [u8; 4] = [10, 66, 0, 1];

/// Default client DNS resolver IPv6 address inside the tunnel (`fd66:b11d::1`).
pub const DEFAULT_CLIENT_DNS_IPV6: [u8; 16] = DEFAULT_SERVER_TUN_IPV6;

/// Client-side 3-state kill-switch enforcement mode (`Off` by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KillSwitchMode {
    #[default]
    Off,
    Standard,
    StrictLockdown,
}

impl KillSwitchMode {
    /// Canonical lowercase wire/CLI/settings token for this kill-switch mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Standard => "standard",
            Self::StrictLockdown => "strict",
        }
    }

    /// Parses a kill-switch mode token case-insensitively, failing closed on unknown values.
    pub fn parse_str(raw: &str) -> Result<Self, VpnError> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("off") {
            Ok(Self::Off)
        } else if trimmed.eq_ignore_ascii_case("standard")
            || trimmed.eq_ignore_ascii_case("lan-safe")
        {
            Ok(Self::Standard)
        } else if trimmed.eq_ignore_ascii_case("strict")
            || trimmed.eq_ignore_ascii_case("strict-lockdown")
        {
            Ok(Self::StrictLockdown)
        } else {
            Err(VpnError::InvalidInput)
        }
    }
}

/// Derives the deterministic ULA tunnel IPv6 address (`fd66:b11d::<c><d>`) from an IPv4 tunnel address.
pub const fn tun_ipv6_from_ipv4(ipv4: [u8; 4]) -> [u8; 16] {
    [
        0xfd, 0x66, 0xb1, 0x1d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, ipv4[2], ipv4[3],
    ]
}

/// Formats a 16-byte IPv6 address in canonical RFC 5952 text form (`wasm32`-clean).
pub fn format_ipv6(ip: [u8; 16]) -> String {
    std::net::Ipv6Addr::from(ip).to_string()
}

/// Fixed wire size in bytes of an encoded `HandshakeInitMsg`.
pub const HANDSHAKE_INIT_WIRE_LEN: usize = 130;

/// Fixed wire size in bytes of an encoded `HandshakeRespMsg` with L3 parameters.
pub const HANDSHAKE_RESP_WIRE_LEN: usize = 76;

/// Maximum Layer-3 IP packet size accepted at the TUN/wire boundary.
pub const MAX_L3_PACKET_LEN: usize = 4096;

/// AEAD Poly1305 tag length in bytes (`WIRE_HEADER_LEN + TAG_LEN = 44B` overhead).
pub const WIRE_TAG_LEN: usize = 16;

/// Session network parameters assigned by the server in `HandshakeResp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L3SessionParams {
    pub assigned_ipv4: [u8; 4],
    pub dns_ipv4: [u8; 4],
    pub mtu: u16,
}

impl L3SessionParams {
    /// Deterministic `/64` tunnel IPv6 address derived from `assigned_ipv4` (`fd66:b11d::<c><d>`).
    pub const fn assigned_ipv6(&self) -> [u8; 16] {
        tun_ipv6_from_ipv4(self.assigned_ipv4)
    }

    /// Deterministic `/64` tunnel DNS IPv6 address derived from `dns_ipv4`.
    pub const fn dns_ipv6(&self) -> [u8; 16] {
        tun_ipv6_from_ipv4(self.dns_ipv4)
    }
}

impl Default for L3SessionParams {
    fn default() -> Self {
        Self {
            assigned_ipv4: [10, 66, 0, 2],
            dns_ipv4: DEFAULT_CLIENT_DNS_IPV4,
            mtu: DEFAULT_L3_MTU,
        }
    }
}

/// Safe decoded Layer-3 wire frame variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L3WireFrame {
    HandshakeInit(HandshakeInitMsg),
    HandshakeResp(HandshakeRespMsg, L3SessionParams),
    Data {
        session_id: u64,
        counter: u64,
        payload: Vec<u8>,
    },
    Keepalive {
        session_id: u64,
        counter: u64,
    },
}

/// Safe kernel/loopback Layer-3 packet I/O boundary (`#![forbid(unsafe_code)]`).
///
/// Implementations may be non-blocking or use short read timeouts, returning
/// `std::io::ErrorKind::WouldBlock` or `TimedOut` when no packet is currently queued.
#[cfg(not(target_arch = "wasm32"))]
pub trait L3PacketIo: Send {
    fn read_packet(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    fn write_packet(&mut self, pkt: &[u8]) -> std::io::Result<usize>;
    fn iface_name(&self) -> &str;

    /// Writes a batch of decrypted L3 IP packets stored in a flat buffer + `(start, end)` ranges.
    /// Linux TUN overrides this with `IFF_VNET_HDR` GRO TCP coalescing (`1` `writev` per super-packet).
    fn write_packets_batch(
        &mut self,
        buf: &[u8],
        ranges: &[(usize, usize)],
    ) -> std::io::Result<usize> {
        let mut wrote = 0usize;
        for &(s, e) in ranges {
            self.write_packet(&buf[s..e])?;
            wrote += 1;
        }
        Ok(wrote)
    }

    /// Optionally parks the calling thread in an OS event wait (`poll`) until
    /// either this TUN handle or `udp_sock` becomes readable (up to `max_wait`).
    /// Returns `true` if the OS wait ran, or `false` to fall back to timed sleep.
    fn wait_readable(
        &self,
        _udp_sock: &std::net::UdpSocket,
        _max_wait: std::time::Duration,
    ) -> bool {
        false
    }
}

/// One endpoint of an in-memory `LoopbackTunPair` implementing `L3PacketIo`.
#[cfg(not(target_arch = "wasm32"))]
pub struct LoopbackTunEnd {
    iface: String,
    tx: std::sync::mpsc::Sender<Vec<u8>>,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    read_timeout: std::time::Duration,
}

#[cfg(not(target_arch = "wasm32"))]
impl LoopbackTunEnd {
    /// Sets the timeout used by `read_packet` before returning `WouldBlock`.
    pub fn set_read_timeout(&mut self, timeout: std::time::Duration) {
        self.read_timeout = timeout;
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl L3PacketIo for LoopbackTunEnd {
    fn read_packet(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.rx.recv_timeout(self.read_timeout) {
            Ok(pkt) => {
                if pkt.len() > buf.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "packet exceeds caller buffer",
                    ));
                }
                let dst = buf.get_mut(..pkt.len()).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "short buffer")
                })?;
                dst.copy_from_slice(&pkt);
                Ok(pkt.len())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "loopback tun read timeout",
            )),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "loopback tun peer disconnected",
            )),
        }
    }

    fn write_packet(&mut self, pkt: &[u8]) -> std::io::Result<usize> {
        if pkt.is_empty() || pkt.len() > MAX_L3_PACKET_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid packet length",
            ));
        }
        self.tx.send(pkt.to_vec()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "loopback tun peer disconnected",
            )
        })?;
        Ok(pkt.len())
    }

    fn iface_name(&self) -> &str {
        &self.iface
    }
}

/// Connected bidirectional pair of `LoopbackTunEnd` interfaces for rootless real-UDP tests.
#[cfg(not(target_arch = "wasm32"))]
pub struct LoopbackTunPair {
    pub a: LoopbackTunEnd,
    pub b: LoopbackTunEnd,
}

#[cfg(not(target_arch = "wasm32"))]
impl LoopbackTunPair {
    /// Creates a connected loopback TUN pair with a 5 ms default read timeout.
    pub fn new(iface_a: &str, iface_b: &str) -> Self {
        Self::with_timeout(iface_a, iface_b, std::time::Duration::from_millis(5))
    }

    /// Creates a connected loopback TUN pair with an explicit read timeout.
    pub fn with_timeout(
        iface_a: &str,
        iface_b: &str,
        read_timeout: std::time::Duration,
    ) -> Self {
        let (tx_a, rx_b) = std::sync::mpsc::channel();
        let (tx_b, rx_a) = std::sync::mpsc::channel();
        Self {
            a: LoopbackTunEnd {
                iface: iface_a.to_string(),
                tx: tx_a,
                rx: rx_a,
                read_timeout,
            },
            b: LoopbackTunEnd {
                iface: iface_b.to_string(),
                tx: tx_b,
                rx: rx_b,
                read_timeout,
            },
        }
    }

    /// Splits the pair into its two independent `L3PacketIo` endpoints.
    pub fn split(self) -> (LoopbackTunEnd, LoopbackTunEnd) {
        (self.a, self.b)
    }
}

/// Encodes `HandshakeInitMsg` into exact 130-byte `BVPN0001` wire format:
/// `[8B BVPN_MAGIC][1B MSG_HANDSHAKE_INIT][1B flags=0][32B client_ephemeral_pub][72B encrypted_pass][16B tag]`.
pub fn encode_handshake_init(msg: &HandshakeInitMsg) -> [u8; HANDSHAKE_INIT_WIRE_LEN] {
    let mut out = [0u8; HANDSHAKE_INIT_WIRE_LEN];
    out[0..8].copy_from_slice(&BVPN_MAGIC);
    out[8] = MSG_HANDSHAKE_INIT;
    out[9] = 0;
    out[10..42].copy_from_slice(&msg.client_ephemeral_pub);
    out[42..114].copy_from_slice(&msg.encrypted_pass);
    out[114..130].copy_from_slice(&msg.tag);
    out
}

/// Decodes a 130-byte `HandshakeInitMsg`, failing closed on bad length, magic, or flags.
pub fn decode_handshake_init(raw: &[u8]) -> Result<HandshakeInitMsg, VpnError> {
    if raw.len() != HANDSHAKE_INIT_WIRE_LEN {
        return Err(VpnError::InvalidLength);
    }
    if raw.get(0..8) != Some(&BVPN_MAGIC[..]) {
        return Err(VpnError::BadMagic);
    }
    if raw.get(8).copied() != Some(MSG_HANDSHAKE_INIT) || raw.get(9).copied() != Some(0) {
        return Err(VpnError::InvalidInput);
    }
    let mut client_ephemeral_pub = [0u8; 32];
    let mut encrypted_pass = [0u8; 72];
    let mut tag = [0u8; 16];
    client_ephemeral_pub.copy_from_slice(raw.get(10..42).ok_or(VpnError::InvalidLength)?);
    encrypted_pass.copy_from_slice(raw.get(42..114).ok_or(VpnError::InvalidLength)?);
    tag.copy_from_slice(raw.get(114..130).ok_or(VpnError::InvalidLength)?);
    Ok(HandshakeInitMsg {
        client_ephemeral_pub,
        encrypted_pass,
        tag,
    })
}

/// Encodes `HandshakeRespMsg` plus `L3SessionParams` into exact 76-byte `BVPN0001` wire format:
/// `[8B BVPN_MAGIC][1B MSG_HANDSHAKE_RESP][1B flags=0][32B server_ephemeral_pub][8B session_id LE][16B confirm_tag][4B assigned_ipv4][4B dns_ipv4][2B mtu LE]`.
pub fn encode_handshake_resp(
    msg: &HandshakeRespMsg,
    assigned_ipv4: [u8; 4],
    dns_ipv4: [u8; 4],
    mtu: u16,
) -> [u8; HANDSHAKE_RESP_WIRE_LEN] {
    let mut out = [0u8; HANDSHAKE_RESP_WIRE_LEN];
    out[0..8].copy_from_slice(&BVPN_MAGIC);
    out[8] = MSG_HANDSHAKE_RESP;
    out[9] = 0;
    out[10..42].copy_from_slice(&msg.server_ephemeral_pub);
    out[42..50].copy_from_slice(&msg.session_id.to_le_bytes());
    out[50..66].copy_from_slice(&msg.confirm_tag);
    out[66..70].copy_from_slice(&assigned_ipv4);
    out[70..74].copy_from_slice(&dns_ipv4);
    out[74..76].copy_from_slice(&mtu.to_le_bytes());
    out
}

/// Decodes a 76-byte `HandshakeRespMsg` and its `L3SessionParams`.
pub fn decode_handshake_resp(raw: &[u8]) -> Result<(HandshakeRespMsg, L3SessionParams), VpnError> {
    if raw.len() != HANDSHAKE_RESP_WIRE_LEN {
        return Err(VpnError::InvalidLength);
    }
    if raw.get(0..8) != Some(&BVPN_MAGIC[..]) {
        return Err(VpnError::BadMagic);
    }
    if raw.get(8).copied() != Some(MSG_HANDSHAKE_RESP) || raw.get(9).copied() != Some(0) {
        return Err(VpnError::InvalidInput);
    }
    let mut server_ephemeral_pub = [0u8; 32];
    let mut sid_bytes = [0u8; 8];
    let mut confirm_tag = [0u8; 16];
    let mut assigned_ipv4 = [0u8; 4];
    let mut dns_ipv4 = [0u8; 4];
    let mut mtu_bytes = [0u8; 2];

    server_ephemeral_pub.copy_from_slice(raw.get(10..42).ok_or(VpnError::InvalidLength)?);
    sid_bytes.copy_from_slice(raw.get(42..50).ok_or(VpnError::InvalidLength)?);
    confirm_tag.copy_from_slice(raw.get(50..66).ok_or(VpnError::InvalidLength)?);
    assigned_ipv4.copy_from_slice(raw.get(66..70).ok_or(VpnError::InvalidLength)?);
    dns_ipv4.copy_from_slice(raw.get(70..74).ok_or(VpnError::InvalidLength)?);
    mtu_bytes.copy_from_slice(raw.get(74..76).ok_or(VpnError::InvalidLength)?);

    let mtu = u16::from_le_bytes(mtu_bytes);
    if mtu < 576 {
        return Err(VpnError::InvalidInput);
    }
    let resp = HandshakeRespMsg {
        server_ephemeral_pub,
        session_id: u64::from_le_bytes(sid_bytes),
        confirm_tag,
    };
    let params = L3SessionParams {
        assigned_ipv4,
        dns_ipv4,
        mtu,
    };
    Ok((resp, params))
}

/// Seals a raw L3 IPv4/IPv6 packet inside an authenticated `BVPN0001` `MSG_DATA` frame.
pub fn encode_data_frame(
    key: &[u8; 32],
    session_id: u64,
    counter: u64,
    ip_packet: &[u8],
) -> Result<Vec<u8>, VpnError> {
    if ip_packet.is_empty() || ip_packet.len() > MAX_L3_PACKET_LEN {
        return Err(VpnError::InvalidLength);
    }
    seal_wire_packet(key, MSG_DATA, 0, session_id, counter, ip_packet)
}

/// Seals an authenticated `BVPN0001` `MSG_KEEPALIVE` frame.
pub fn encode_keepalive_frame(
    key: &[u8; 32],
    session_id: u64,
    counter: u64,
) -> Result<Vec<u8>, VpnError> {
    seal_wire_packet(key, MSG_KEEPALIVE, 0, session_id, counter, &[])
}

/// Inspects unauthenticated `BVPN0001` header `(msg_type, Some(session_id))` for session lookup.
///
/// Always verify AEAD before trusting `session_id` or updating replay/roaming state.
pub fn peek_wire_msg_and_session(raw: &[u8]) -> Result<(u8, Option<u64>), VpnError> {
    if raw.len() < 10 {
        return Err(VpnError::InvalidLength);
    }
    if raw.get(0..8) != Some(&BVPN_MAGIC[..]) {
        return Err(VpnError::BadMagic);
    }
    let msg_type = raw.get(8).copied().ok_or(VpnError::InvalidLength)?;
    match msg_type {
        MSG_HANDSHAKE_INIT | MSG_HANDSHAKE_RESP => Ok((msg_type, None)),
        MSG_DATA | MSG_KEEPALIVE => {
            if raw.len() < WIRE_HEADER_LEN + WIRE_TAG_LEN {
                return Err(VpnError::InvalidLength);
            }
            let mut sid_bytes = [0u8; 8];
            sid_bytes.copy_from_slice(raw.get(12..20).ok_or(VpnError::InvalidLength)?);
            Ok((msg_type, Some(u64::from_le_bytes(sid_bytes))))
        }
        _ => Err(VpnError::InvalidInput),
    }
}

/// Opens and authenticates a `MSG_DATA` or `MSG_KEEPALIVE` frame bound to `expected_session_id`.
pub fn open_l3_wire_packet(
    key: &[u8; 32],
    raw: &[u8],
    expected_session_id: u64,
    replay: Option<&mut ReplayWindow64>,
) -> Result<WirePacket, VpnError> {
    let (msg_type, sid_opt) = peek_wire_msg_and_session(raw)?;
    if msg_type != MSG_DATA && msg_type != MSG_KEEPALIVE {
        return Err(VpnError::InvalidInput);
    }
    if sid_opt != Some(expected_session_id) {
        return Err(VpnError::AuthFailed);
    }
    let pkt = open_wire_packet(key, raw, replay)?;
    if pkt.session_id != expected_session_id {
        return Err(VpnError::AuthFailed);
    }
    if pkt.msg_type != MSG_DATA && pkt.msg_type != MSG_KEEPALIVE {
        return Err(VpnError::InvalidInput);
    }
    Ok(pkt)
}

/// Zero-allocation variant of `open_l3_wire_packet` reusing `out_payload`.
pub fn open_l3_wire_packet_into(
    key: &[u8; 32],
    raw: &[u8],
    expected_session_id: u64,
    replay: &mut ReplayWindow1024,
    out_payload: &mut Vec<u8>,
) -> Result<WireHeader, VpnError> {
    let (msg_type, sid_opt) = peek_wire_msg_and_session(raw)?;
    if msg_type != MSG_DATA && msg_type != MSG_KEEPALIVE {
        out_payload.clear();
        return Err(VpnError::InvalidInput);
    }
    if sid_opt != Some(expected_session_id) {
        out_payload.clear();
        return Err(VpnError::AuthFailed);
    }
    let hdr = open_wire_packet_into(key, raw, replay, out_payload)?;
    if hdr.session_id != expected_session_id {
        out_payload.clear();
        return Err(VpnError::AuthFailed);
    }
    if hdr.msg_type != MSG_DATA && hdr.msg_type != MSG_KEEPALIVE {
        out_payload.clear();
        return Err(VpnError::InvalidInput);
    }
    Ok(hdr)
}

fn validate_ipv4_header(pkt: &[u8]) -> Option<usize> {
    let vihl = *pkt.first()?;
    if (vihl >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(vihl & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let hi = *pkt.get(2)?;
    let lo = *pkt.get(3)?;
    let total_len = usize::from(u16::from_be_bytes([hi, lo]));
    if total_len < ihl || total_len > pkt.len() {
        return None;
    }
    Some(ihl)
}

fn validate_ipv6_header(pkt: &[u8]) -> Option<()> {
    let first = *pkt.first()?;
    if (first >> 4) != 6 || pkt.len() < 40 {
        return None;
    }
    let hi = *pkt.get(4)?;
    let lo = *pkt.get(5)?;
    let payload_len = usize::from(u16::from_be_bytes([hi, lo]));
    if 40usize.checked_add(payload_len)? > pkt.len() {
        return None;
    }
    Some(())
}

/// Returns IP version (`4` or `6`) if `pkt` holds a structurally valid minimal IP header.
pub fn ip_version(pkt: &[u8]) -> Option<u8> {
    let first = *pkt.first()?;
    match first >> 4 {
        4 => {
            validate_ipv4_header(pkt)?;
            Some(4)
        }
        6 => {
            validate_ipv6_header(pkt)?;
            Some(6)
        }
        _ => None,
    }
}

/// Returns IP version (`4` or `6`) if `pkt` holds a structurally valid minimal IP header.
pub fn ip_packet_version(pkt: &[u8]) -> Option<u8> {
    ip_version(pkt)
}

fn ipv4_addr_at(pkt: &[u8], offset: usize) -> Option<[u8; 4]> {
    let _ = validate_ipv4_header(pkt)?;
    let end = offset.checked_add(4)?;
    let slice = pkt.get(offset..end)?;
    Some([slice[0], slice[1], slice[2], slice[3]])
}

/// Extracts the IPv4 source address from a valid IPv4 packet; fails closed on truncated/non-IPv4 input.
pub fn ipv4_src_addr(pkt: &[u8]) -> Option<[u8; 4]> {
    ipv4_addr_at(pkt, 12)
}

/// Extracts the IPv4 destination address from a valid IPv4 packet; fails closed on truncated/non-IPv4 input.
pub fn ipv4_dst_addr(pkt: &[u8]) -> Option<[u8; 4]> {
    ipv4_addr_at(pkt, 16)
}

fn ipv6_addr_at(pkt: &[u8], offset: usize) -> Option<[u8; 16]> {
    validate_ipv6_header(pkt)?;
    let end = offset.checked_add(16)?;
    let slice = pkt.get(offset..end)?;
    let mut addr = [0u8; 16];
    addr.copy_from_slice(slice);
    Some(addr)
}

/// Extracts the IPv6 source address from a valid IPv6 packet; fails closed on truncated/non-IPv6 input.
pub fn ipv6_src_addr(pkt: &[u8]) -> Option<[u8; 16]> {
    ipv6_addr_at(pkt, 8)
}

/// Extracts the IPv6 destination address from a valid IPv6 packet; fails closed on truncated/non-IPv6 input.
pub fn ipv6_dst_addr(pkt: &[u8]) -> Option<[u8; 16]> {
    ipv6_addr_at(pkt, 24)
}
