//! Native TCP SOCKS5 -> 2-Hop WSS/BVPN0001 Onion Entry -> Exit -> Target relay.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use crate::multihop_onion::{
    peel_entry_hop, peel_exit_hop, seal_onion_2hop, HopSession, OnionExitRoute,
};
use crate::socks5_wss::{
    classify_socks5_target, decode_ws_frame, encode_socks5_method_ok, encode_socks5_reply,
    encode_ws_binary_frame, parse_socks5_connect, parse_socks5_greeting, Socks5TurboDecision,
};
use crate::wire_packet::{open_wire_packet, seal_wire_packet, ReplayWindow64, MSG_DATA};
use crate::VpnError;

fn map_io(e: std::io::Error) -> VpnError {
    VpnError::IoError(e.to_string())
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn write_len_frame(stream: &mut TcpStream, body: &[u8]) -> Result<(), VpnError> {
    let len = (body.len() as u32).to_be_bytes();
    stream.write_all(&len).map_err(map_io)?;
    stream.write_all(body).map_err(map_io)?;
    stream.flush().map_err(map_io)
}

pub fn read_len_frame(stream: &mut TcpStream) -> Result<Vec<u8>, VpnError> {
    let mut lb = [0u8; 4];
    stream.read_exact(&mut lb).map_err(map_io)?;
    let len = u32::from_be_bytes(lb) as usize;
    if len > 1024 * 1024 {
        return Err(VpnError::InvalidLength);
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(map_io)?;
    Ok(buf)
}

/// Serves one local SOCKS5 client request over a 2-hop WSS-wrapped `BVPN0001`
/// onion link to `entry_addr`, returning `(decision, ws_wire_bytes_sent_to_entry)`.
///
/// Tracker targets are rejected locally (`REP=0x02`) with `0` bytes sent to `entry_addr`.
pub fn serve_socks5_turbo_once(
    listener: &TcpListener,
    entry_addr: &str,
    exit_host: &str,
    exit_port: u16,
    entry_tx: &HopSession,
    exit_tx: &HopSession,
    exit_rx_key: &[u8; 32],
) -> Result<(Socks5TurboDecision, Vec<u8>), VpnError> {
    let (mut cli, _) = listener.accept().map_err(map_io)?;
    let _ = cli.set_nodelay(true);

    let mut gbuf = [0u8; 16];
    let gn = cli.read(&mut gbuf).map_err(map_io)?;
    if !parse_socks5_greeting(gbuf.get(0..gn).ok_or(VpnError::InvalidLength)?)? {
        return Err(VpnError::InvalidInput);
    }
    cli.write_all(&encode_socks5_method_ok()).map_err(map_io)?;

    let mut cbuf = [0u8; 512];
    let cn = cli.read(&mut cbuf).map_err(map_io)?;
    let (req, _) = parse_socks5_connect(cbuf.get(0..cn).ok_or(VpnError::InvalidLength)?)?;

    let decision = classify_socks5_target(&req.addr);
    if decision == Socks5TurboDecision::SinkholeTracker {
        cli.write_all(&encode_socks5_reply(0x02, [0, 0, 0, 0], 0))
            .map_err(map_io)?;
        let _ = cli.flush();
        return Ok((Socks5TurboDecision::SinkholeTracker, Vec::new()));
    }

    cli.write_all(&encode_socks5_reply(0x00, [127, 0, 0, 1], 1080))
        .map_err(map_io)?;

    let mut app_buf = [0u8; 4096];
    let an = cli.read(&mut app_buf).map_err(map_io)?;
    let app_data = app_buf.get(0..an).ok_or(VpnError::InvalidLength)?;

    let route = OnionExitRoute {
        exit_host: exit_host.to_string(),
        exit_port,
        target_host: req.addr.to_host_string(),
        target_port: req.port,
    };
    let onion = seal_onion_2hop(entry_tx, exit_tx, &route, app_data)?;
    let ws_wire = encode_ws_binary_frame(&onion, Some([0x5a, 0xa5, 0x3c, 0xc3]));

    let mut entry_conn = TcpStream::connect(entry_addr).map_err(map_io)?;
    let _ = entry_conn.set_nodelay(true);
    write_len_frame(&mut entry_conn, &ws_wire)?;
    let resp_ws = read_len_frame(&mut entry_conn)?;
    let (_, resp_wire, _) = decode_ws_frame(&resp_ws)?;
    let mut rwin = ReplayWindow64::new();
    let opened = open_wire_packet(exit_rx_key, &resp_wire, Some(&mut rwin))?;
    cli.write_all(&opened.payload).map_err(map_io)?;
    Ok((decision, ws_wire))
}

/// Serves one local SOCKS5 client request over a 2-hop WSS-wrapped `BVPN0001`
/// onion link to `entry_addr`, returning raw wire bytes sent to Entry.
pub fn serve_socks5_once(
    listener: &TcpListener,
    entry_addr: &str,
    exit_host: &str,
    exit_port: u16,
    entry_tx: &HopSession,
    exit_tx: &HopSession,
    exit_rx_key: &[u8; 32],
) -> Result<Vec<u8>, VpnError> {
    let (_, ws_wire) = serve_socks5_turbo_once(
        listener,
        entry_addr,
        exit_host,
        exit_port,
        entry_tx,
        exit_tx,
        exit_rx_key,
    )?;
    Ok(ws_wire)
}

/// Entry relay peels outer onion layer, forwards opaque inner ciphertext to
/// Exit, and relays Exit's encrypted response back without reading it.
pub fn serve_entry_once(
    listener: &TcpListener,
    entry_key: &[u8; 32],
) -> Result<Vec<u8>, VpnError> {
    let (mut cli, _) = listener.accept().map_err(map_io)?;
    let _ = cli.set_nodelay(true);
    let ws_in = read_len_frame(&mut cli)?;
    let (_, outer, _) = decode_ws_frame(&ws_in)?;
    let mut rwin = ReplayWindow64::new();
    let peeled = peel_entry_hop(entry_key, &outer, Some(&mut rwin))?;
    let next_addr = format_host_port(&peeled.next_hop_host, peeled.next_hop_port);
    let mut exit_conn = TcpStream::connect(&next_addr).map_err(map_io)?;
    let _ = exit_conn.set_nodelay(true);
    write_len_frame(&mut exit_conn, &peeled.inner_packet)?;
    let resp_inner = read_len_frame(&mut exit_conn)?;
    let resp_ws = encode_ws_binary_frame(&resp_inner, None);
    write_len_frame(&mut cli, &resp_ws)?;
    Ok(peeled.inner_packet)
}

/// Exit relay peels inner layer, connects to target TCP server, and seals
/// target's response back to client with `exit_rx_key`.
pub fn serve_exit_once(
    listener: &TcpListener,
    exit_tx_key: &[u8; 32],
    exit_rx_key: &[u8; 32],
) -> Result<(), VpnError> {
    let (mut entry, _) = listener.accept().map_err(map_io)?;
    let _ = entry.set_nodelay(true);
    let inner = read_len_frame(&mut entry)?;
    let mut rwin = ReplayWindow64::new();
    let peeled = peel_exit_hop(exit_tx_key, &inner, Some(&mut rwin))?;
    let target_addr = format_host_port(&peeled.target_host, peeled.target_port);
    let mut target = TcpStream::connect(&target_addr).map_err(map_io)?;
    let _ = target.set_nodelay(true);
    target.write_all(&peeled.payload).map_err(map_io)?;
    let mut resp_buf = [0u8; 4096];
    let rn = target.read(&mut resp_buf).map_err(map_io)?;
    let resp_slice = resp_buf.get(0..rn).ok_or(VpnError::InvalidLength)?;
    let sealed = seal_wire_packet(exit_rx_key, MSG_DATA, 0x02, 99, 1, resp_slice)?;
    write_len_frame(&mut entry, &sealed)
}
