use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::VpnError;

use super::consts::{RELAY_BUF_SIZE, WS_OP_BINARY, WS_OP_CLOSE, WS_OP_CONT, WS_OP_PING, WS_OP_PONG};
use super::ws_frame::{
    base64_encode, compute_ws_accept, encode_connect_frame, map_io, next_ws_mask, next_ws_nonce_16,
    parse_http_header, read_ws_frame_from_stream, write_ws_binary_frame, write_ws_frame,
};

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

pub(super) enum RelayOpenError {
    ConnectFailed(VpnError),
    AuthFailed,
    HandshakeFailed,
    Rejected(String),
    Io(VpnError),
}

impl RelayOpenError {
    pub(super) fn into_vpn_error(self) -> VpnError {
        match self {
            Self::ConnectFailed(e) | Self::Io(e) => e,
            Self::AuthFailed => VpnError::AuthFailed,
            Self::HandshakeFailed => VpnError::HandshakeFailed,
            Self::Rejected(err_txt) => VpnError::IoError(format!("relay_rejected:{err_txt}")),
        }
    }
}

pub(super) struct OpenedWssTunnel {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    tcp_shutdown: Option<TcpStream>,
    openssl_child: Option<Arc<Mutex<Child>>>,
}

pub(super) fn open_wss_relay_tunnel(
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

pub(super) fn pump_tcp_and_ws(cli: TcpStream, tunnel: OpenedWssTunnel) -> Result<(), VpnError> {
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
