use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::socks5_wss::{
    classify_socks5_target, encode_socks5_method_ok, encode_socks5_reply, parse_socks5_connect,
    parse_socks5_greeting, Socks5TurboDecision,
};
use crate::VpnError;

use super::forward::{
    open_wss_relay_tunnel, parse_relay_url, pump_tcp_and_ws, RelayEndpoint, RelayOpenError,
};
use super::ws_frame::map_io;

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
