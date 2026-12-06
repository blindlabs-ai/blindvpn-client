//! 2-Hop Multi-Hop Onion Relay (`Entry -> Exit`) over nested `BVPN0001`
//! `ChaCha20-Poly1305` frames.
//!
//! Entry sees only `(next_hop_host, next_hop_port)` + opaque `inner_packet`,
//! never the destination host or application payload. Exit sees only
//! `(target_host, target_port)` + payload arriving from Entry, never client IP.

use crate::compress_frame::{CompressOptions, CompressStats};
use crate::wire_packet::{
    open_wire_packet, seal_wire_packet, seal_wire_packet_with_opts, ReplayWindow64, MSG_DATA,
    MSG_ONION_ENTRY,
};
use crate::VpnError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopSession {
    pub key: [u8; 32],
    pub session_id: u64,
    pub counter: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionExitRoute {
    pub exit_host: String,
    pub exit_port: u16,
    pub target_host: String,
    pub target_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPeelResult {
    pub next_hop_host: String,
    pub next_hop_port: u16,
    pub inner_packet: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitPeelResult {
    pub target_host: String,
    pub target_port: u16,
    pub payload: Vec<u8>,
}

fn encode_route_blob(host: &str, port: u16, body: &[u8]) -> Result<Vec<u8>, VpnError> {
    let hb = host.as_bytes();
    if hb.is_empty() || hb.len() > 255 {
        return Err(VpnError::InvalidInput);
    }
    let mut out = Vec::with_capacity(4 + hb.len() + body.len());
    out.extend_from_slice(&(hb.len() as u16).to_le_bytes());
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn decode_route_blob(blob: &[u8]) -> Result<(String, u16, Vec<u8>), VpnError> {
    if blob.len() < 4 {
        return Err(VpnError::InvalidLength);
    }
    let mut len_arr = [0u8; 2];
    len_arr.copy_from_slice(blob.get(0..2).ok_or(VpnError::InvalidLength)?);
    let host_len = usize::from(u16::from_le_bytes(len_arr));
    if host_len == 0 || host_len > 255 || blob.len() < 4 + host_len {
        return Err(VpnError::InvalidLength);
    }
    let host_slice = blob
        .get(2..2 + host_len)
        .ok_or(VpnError::InvalidLength)?;
    let host = String::from_utf8(host_slice.to_vec()).map_err(|_| VpnError::InvalidInput)?;
    let mut port_arr = [0u8; 2];
    port_arr.copy_from_slice(
        blob.get(2 + host_len..4 + host_len)
            .ok_or(VpnError::InvalidLength)?,
    );
    let port = u16::from_le_bytes(port_arr);
    let body = blob
        .get(4 + host_len..)
        .ok_or(VpnError::InvalidLength)?
        .to_vec();
    Ok((host, port, body))
}

/// Encrypts `app_payload` first for the Exit node, then wraps the resulting
/// ciphertext for the Entry node.
pub fn seal_onion_2hop(
    entry: &HopSession,
    exit: &HopSession,
    route: &OnionExitRoute,
    app_payload: &[u8],
) -> Result<Vec<u8>, VpnError> {
    let inner_plain = encode_route_blob(&route.target_host, route.target_port, app_payload)?;
    let inner_frame = seal_wire_packet(
        &exit.key,
        MSG_DATA,
        0x02,
        exit.session_id,
        exit.counter,
        &inner_plain,
    )?;
    let outer_plain = encode_route_blob(&route.exit_host, route.exit_port, &inner_frame)?;
    seal_wire_packet(
        &entry.key,
        MSG_ONION_ENTRY,
        0x01,
        entry.session_id,
        entry.counter,
        &outer_plain,
    )
}

/// Compresses the inner exit payload statelessly before Exit AEAD sealing,
/// then wraps the resulting compact ciphertext for the Entry relay.
pub fn seal_onion_2hop_with_opts(
    entry: &HopSession,
    exit: &HopSession,
    route: &OnionExitRoute,
    app_payload: &[u8],
    opts: CompressOptions,
) -> Result<(Vec<u8>, CompressStats), VpnError> {
    let inner_plain = encode_route_blob(&route.target_host, route.target_port, app_payload)?;
    let (inner_frame, stats) = seal_wire_packet_with_opts(
        &exit.key,
        MSG_DATA,
        0x02,
        exit.session_id,
        exit.counter,
        &inner_plain,
        opts,
    )?;
    let outer_plain = encode_route_blob(&route.exit_host, route.exit_port, &inner_frame)?;
    let outer_frame = seal_wire_packet(
        &entry.key,
        MSG_ONION_ENTRY,
        0x01,
        entry.session_id,
        entry.counter,
        &outer_plain,
    )?;
    Ok((outer_frame, stats))
}

fn peel_hop_layer(
    key: &[u8; 32],
    frame: &[u8],
    expected_msg_type: u8,
    replay: Option<&mut ReplayWindow64>,
) -> Result<(String, u16, Vec<u8>), VpnError> {
    let pkt = open_wire_packet(key, frame, replay)?;
    if pkt.msg_type != expected_msg_type {
        return Err(VpnError::InvalidInput);
    }
    decode_route_blob(&pkt.payload)
}

/// Entry node peels only the outer layer to learn the next hop and forward
/// the opaque inner `BVPN0001` packet.
pub fn peel_entry_hop(
    entry_key: &[u8; 32],
    outer_frame: &[u8],
    replay: Option<&mut ReplayWindow64>,
) -> Result<EntryPeelResult, VpnError> {
    let (next_hop_host, next_hop_port, inner_packet) =
        peel_hop_layer(entry_key, outer_frame, MSG_ONION_ENTRY, replay)?;
    Ok(EntryPeelResult {
        next_hop_host,
        next_hop_port,
        inner_packet,
    })
}

/// Exit node peels the inner layer to recover the final target host/port and
/// application payload.
pub fn peel_exit_hop(
    exit_key: &[u8; 32],
    inner_frame: &[u8],
    replay: Option<&mut ReplayWindow64>,
) -> Result<ExitPeelResult, VpnError> {
    let (target_host, target_port, payload) =
        peel_hop_layer(exit_key, inner_frame, MSG_DATA, replay)?;
    Ok(ExitPeelResult {
        target_host,
        target_port,
        payload,
    })
}
