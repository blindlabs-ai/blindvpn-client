#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![cfg_attr(not(any(target_os = "windows", target_os = "macos", target_os = "linux")), forbid(unsafe_code))]

//! BlindVPN (`BVPN0001`) native CLI, L3 UDP TUN client/server, & local SOCKS5/WSS daemon.

#[cfg(target_os = "windows")]
#[path = "../os/native_os/native_win32.rs"]
mod native_win32;
#[cfg(target_os = "windows")]
#[path = "../os/native_os/tun_windows.rs"]
mod tun_windows;
#[cfg(target_os = "macos")]
#[path = "../os/native_os/native_macos.rs"]
mod native_macos;
#[cfg(target_os = "macos")]
#[path = "../os/native_os/tun_macos.rs"]
mod tun_macos;
#[cfg(target_os = "linux")]
#[path = "../os/native_os/tun_linux.rs"]
mod tun_linux;
#[cfg(target_os = "linux")]
#[path = "../os/native_os/udp_batch_linux.rs"]
mod udp_batch_linux;
#[path = "../os/native_os/chacha_simd.rs"]
mod chacha_simd;

#[cfg(target_os = "linux")]
struct LinuxUdpBatchDriver {
    rx: udp_batch_linux::UdpRecvBatch,
    tx: udp_batch_linux::UdpSendBatch,
}

#[cfg(target_os = "linux")]
impl LinuxUdpBatchDriver {
    fn new() -> Self {
        Self {
            rx: udp_batch_linux::UdpRecvBatch::new(),
            tx: udp_batch_linux::UdpSendBatch::new(),
        }
    }
}

#[cfg(target_os = "linux")]
impl blindvpn::udp_batch::L3UdpBatchDriver for LinuxUdpBatchDriver {
    fn recv_batch(&mut self, sock: &UdpSocket) -> std::io::Result<usize> {
        if !self.rx.is_empty() {
            self.rx.clear();
        }
        self.rx.recv_batch(sock)
    }

    fn recv_packet(&self, idx: usize) -> Option<(&[u8], SocketAddr)> {
        if idx >= self.rx.len() {
            return None;
        }
        self.rx.packet(idx)
    }

    fn push_send(&mut self, payload: &[u8], dst: SocketAddr) -> bool {
        self.tx.push(payload, dst)
    }

    fn flush_sends(&mut self, sock: &UdpSocket) -> (usize, usize) {
        let staged = self.tx.len();
        if staged == 0 {
            return (0, 0);
        }
        let mut total_sent = 0usize;
        match self.tx.flush(sock) {
            Ok(n) => {
                total_sent = total_sent.saturating_add(n);
            }
            Err(_) => {}
        }
        if !self.tx.is_empty() {
            std::thread::yield_now();
            if let Ok(n2) = self.tx.flush(sock) {
                total_sent = total_sent.saturating_add(n2);
            }
        }
        let dropped = self.tx.len();
        self.tx.clear();
        (total_sent, dropped)
    }
}

use std::env;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blindvpn::chacha_poly::{chacha20_poly1305_open, chacha20_poly1305_seal};
use blindvpn::client_support::{extract_json_str as json_str_field, proxy_gateway_post, DEFAULT_API_BASE as DEFAULT_DESKTOP_API_BASE};
use blindvpn::leak_killswitch::{
    evaluate_egress_packet, is_allowed, EgressPacket, FirewallVerdict, IpAddrKind, IpProto,
    KillSwitchPolicy,
};
use blindvpn::live_relay::{serve_socks5_wss_daemon, DEFAULT_LIVE_RELAY_WSS_URL};
use blindvpn::multihop_onion::{
    peel_entry_hop, peel_exit_hop, seal_onion_2hop, HopSession, OnionExitRoute,
};
use blindvpn::os_drivers::{all_platforms, compile_os_config, parse_platform, TunnelProfile};
use blindvpn::self_update::{
    apply_verified_update_to_path, check_for_update_at, cleanup_stale_old_binary,
    downloads_base_from_api_base, platform_artifact_name,
};
use blindvpn::sha256_hkdf::{sha256, BlindPassToken};
use blindvpn::vpn_l3_client::{L3ClientConfig, L3UdpClient, L3_READY_SENTINEL};
use blindvpn::vpn_l3_proto::{
    format_ipv6, KillSwitchMode, DEFAULT_TUN_IFACE,
};
use blindvpn::wire_packet::ReplayWindow64;
use blindvpn::x25519_kdf::{
    x25519_basepoint, HandshakeInitiator, HandshakeResponder, KeyPair,
};
use blindvpn::{hex_decode, hex_encode, VpnError};

fn default_profile() -> TunnelProfile {
    TunnelProfile {
        interface_name: "bvpn0".to_string(),
        tunnel_ipv4: "10.66.0.2".to_string(),
        dns_ipv4: "10.66.0.1".to_string(),
        entry_endpoint_ip: "blindvpn.lol".to_string(),
        entry_endpoint_port: 51820,
        exit_node_name: "US-East-Virginia".to_string(),
        mtu: 1420,
        kill_switch: true,
        block_ipv6: true,
        split_cidrs: vec!["192.168.0.0/16".to_string()],
    }
}

fn cmd_keygen() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut seed = [0u8; 32];
    seed[0..16].copy_from_slice(&nanos.to_le_bytes());
    seed[16..24].copy_from_slice(&u64::from(std::process::id()).to_le_bytes());
    seed[24..32].copy_from_slice(b"BVPNKEY!");
    let sk = sha256(&seed);
    let kp = KeyPair::from_secret(sk);
    println!("BVPN0001 X25519 KeyPair:");
    println!("  public_hex: {}", hex_encode(&kp.public));
    println!("  secret_hex: {}", hex_encode(&kp.secret));
}

fn cmd_gen_config(os_arg: &str) -> Result<(), VpnError> {
    let plat = parse_platform(os_arg)?;
    let cfg = compile_os_config(plat, &default_profile())?;
    println!("# file: {} ({})", cfg.filename, cfg.mime_type);
    println!("# hint: {}", cfg.activation_hint);
    print!("{}", cfg.config_body);
    Ok(())
}

fn cmd_selftest() -> Result<(), VpnError> {
    let key_v = hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")?;
    let nonce_v = hex_decode("070000004041424344454647")?;
    let aad_v = hex_decode("50515253c0c1c2c3c4c5c6c7")?;
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&key_v);
    nonce.copy_from_slice(&nonce_v);
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let (ct, tag) = chacha20_poly1305_seal(&key, &nonce, &aad_v, pt);
    let exp_tag = hex_decode("1ae10b594f09e26a7e902ecbd0600691")?;
    if tag.as_slice() != exp_tag.as_slice() {
        return Err(VpnError::AuthFailed);
    }
    let opened = chacha20_poly1305_open(&key, &nonce, &aad_v, &ct, &tag)?;
    if opened.as_slice() != pt.as_slice() {
        return Err(VpnError::AuthFailed);
    }

    let alice_sk_v = hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")?;
    let exp_pk_v = hex_decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")?;
    let mut alice_sk = [0u8; 32];
    alice_sk.copy_from_slice(&alice_sk_v);
    if x25519_basepoint(&alice_sk).as_slice() != exp_pk_v.as_slice() {
        return Err(VpnError::HandshakeFailed);
    }

    let issuer = [0x11u8; 32];
    let pq_psk = [0x22u8; 32];
    let srv_kp = KeyPair::from_secret([0x33u8; 32]);
    let pass = BlindPassToken::mint(&issuer, &[0x44u8; 32], 20261127, &[0x55u8; 16]);
    let ini = HandshakeInitiator::new([0x66u8; 32], srv_kp.public, pq_psk, pass);
    let rsp = HandshakeResponder::new(srv_kp.secret, [0x77u8; 32], pq_psk, issuer);
    let init_msg = ini.build_init()?;
    let (resp_msg, srv_keys) = rsp.accept_init(&init_msg, 42)?;
    let cli_keys = ini.complete(&resp_msg)?;
    if cli_keys.tx_key != srv_keys.rx_key || cli_keys.rx_key != srv_keys.tx_key {
        return Err(VpnError::HandshakeFailed);
    }

    let entry_s = HopSession {
        key: cli_keys.tx_key,
        session_id: 42,
        counter: 1,
    };
    let exit_s = HopSession {
        key: [0x88u8; 32],
        session_id: 99,
        counter: 1,
    };
    let route = OnionExitRoute {
        exit_host: "10.0.0.2".to_string(),
        exit_port: 443,
        target_host: "example.invalid".to_string(),
        target_port: 443,
    };
    let onion = seal_onion_2hop(&entry_s, &exit_s, &route, b"BLINDVPN-SELFTEST")?;
    let mut w1 = ReplayWindow64::new();
    let mut w2 = ReplayWindow64::new();
    let e1 = peel_entry_hop(&entry_s.key, &onion, Some(&mut w1))?;
    let e2 = peel_exit_hop(&exit_s.key, &e1.inner_packet, Some(&mut w2))?;
    if e2.payload != b"BLINDVPN-SELFTEST" {
        return Err(VpnError::AuthFailed);
    }

    let pol = KillSwitchPolicy {
        kill_switch_armed: true,
        tunnel_up: true,
        vpn_endpoint_v4: [198, 51, 100, 10],
        vpn_endpoint_port: 51820,
        block_dns_leaks: true,
        block_webrtc_leaks: true,
        block_ipv6_leaks: true,
        split_rules: vec![],
    };
    let dns_pkt = EgressPacket {
        dst_ip: IpAddrKind::V4([8, 8, 8, 8]),
        dst_port: 53,
        proto: IpProto::Udp,
        via_tunnel: false,
        app_id: "browser".to_string(),
    };
    let verdict = evaluate_egress_packet(&pol, &dns_pkt);
    if verdict != FirewallVerdict::DropDnsLeak || is_allowed(&verdict) {
        return Err(VpnError::InvalidInput);
    }

    let prof = default_profile();
    for plat in all_platforms() {
        let cfg = compile_os_config(plat, &prof)?;
        if cfg.config_body.is_empty() {
            return Err(VpnError::UnsupportedPlatform);
        }
    }
    println!("BLINDVPN_SELFTEST_OK: rfc8439=PASS rfc7748=PASS pq_handshake=PASS onion_2hop=PASS killswitch=PASS os_drivers=7/7");
    Ok(())
}




const DEFAULT_PROBE_TIMEOUT_MS: u64 = 1_500;
const DEFAULT_PROBE_TCP_TARGET: &str = "1.1.1.1:443";
const DEFAULT_PROBE_DNS_TARGET: &str = "1.1.1.1:53";
const DEFAULT_PROBE_STUN_TARGET: &str = "74.125.250.129:19302";
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeBoundaryArgs {
    timeout_ms: u64,
    write_status: Option<PathBuf>,
    tcp_target: String,
    dns_target: String,
    stun_target: String,
}

fn parse_probe_boundary_args(args: &[String]) -> Result<ProbeBoundaryArgs, VpnError> {
    let mut cfg = ProbeBoundaryArgs {
        timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
        write_status: None,
        tcp_target: DEFAULT_PROBE_TCP_TARGET.to_owned(),
        dns_target: DEFAULT_PROBE_DNS_TARGET.to_owned(),
        stun_target: DEFAULT_PROBE_STUN_TARGET.to_owned(),
    };
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--timeout-ms" => {
                i += 1;
                let v = args.get(i).ok_or(VpnError::InvalidInput)?;
                let ms: u64 = v.parse().map_err(|_| VpnError::InvalidInput)?;
                if ms == 0 {
                    return Err(VpnError::InvalidInput);
                }
                cfg.timeout_ms = ms;
            }
            "--write-status" => {
                i += 1;
                let v = args.get(i).ok_or(VpnError::InvalidInput)?;
                if v.trim().is_empty() {
                    return Err(VpnError::InvalidInput);
                }
                cfg.write_status = Some(PathBuf::from(v));
            }
            "--tcp-target" => {
                i += 1;
                let v = args.get(i).ok_or(VpnError::InvalidInput)?;
                if v.trim().is_empty() {
                    return Err(VpnError::InvalidInput);
                }
                cfg.tcp_target = v.clone();
            }
            "--dns-target" => {
                i += 1;
                let v = args.get(i).ok_or(VpnError::InvalidInput)?;
                if v.trim().is_empty() {
                    return Err(VpnError::InvalidInput);
                }
                cfg.dns_target = v.clone();
            }
            "--stun-target" => {
                i += 1;
                let v = args.get(i).ok_or(VpnError::InvalidInput)?;
                if v.trim().is_empty() {
                    return Err(VpnError::InvalidInput);
                }
                cfg.stun_target = v.clone();
            }
            _ => return Err(VpnError::InvalidInput),
        }
        i += 1;
    }
    Ok(cfg)
}

fn build_dns_a_query_example_com(txid: [u8; 2]) -> [u8; 29] {
    [
        txid[0], txid[1], // Transaction ID
        0x01, 0x00,       // Flags: standard query, RD=1
        0x00, 0x01,       // QDCOUNT = 1
        0x00, 0x00,       // ANCOUNT = 0
        0x00, 0x00,       // NSCOUNT = 0
        0x00, 0x00,       // ARCOUNT = 0
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
        0x03, b'c', b'o', b'm',
        0x00,             // End of QNAME
        0x00, 0x01,       // QTYPE = A
        0x00, 0x01,       // QCLASS = IN
    ]
}

fn is_valid_dns_reply(buf: &[u8], txid: [u8; 2]) -> bool {
    buf.len() >= 12 && buf[0] == txid[0] && buf[1] == txid[1] && (buf[2] & 0x80) != 0
}

fn build_stun_binding_request(txid: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0] = 0x00;
    pkt[1] = 0x01; // Binding Request
    pkt[2] = 0x00;
    pkt[3] = 0x00; // Message Length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&txid);
    pkt
}

fn is_valid_stun_reply(buf: &[u8], txid: [u8; 12]) -> bool {
    buf.len() >= 20
        && (buf[0] & 0xC0) == 0
        && buf[4..8] == STUN_MAGIC_COOKIE
        && buf[8..20] == txid
}

fn classify_boundary(tcp_ipv4: bool, udp_dns_ok: bool, udp_stun_ok: bool) -> &'static str {
    if udp_dns_ok || udp_stun_ok {
        "verified"
    } else if tcp_ipv4 {
        "blocked_upstream"
    } else {
        "unprobed"
    }
}

fn format_boundary_probe_json(tcp_ipv4: bool, udp_dns_ok: bool, udp_stun_ok: bool) -> String {
    let udp_external = classify_boundary(tcp_ipv4, udp_dns_ok, udp_stun_ok);
    let suspect = udp_external == "blocked_upstream";
    format!(
        "{{\"ok\":true,\"tcp_ipv4\":{tcp_ipv4},\"udp_dns_ok\":{udp_dns_ok},\"udp_stun_ok\":{udp_stun_ok},\"udp_external\":\"{udp_external}\",\"upstream_firewall_suspect\":{suspect}}}"
    )
}

fn probe_tcp_connect_ok(target: &str, timeout: Duration) -> bool {
    let Ok(addrs) = target.to_socket_addrs() else {
        return false;
    };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

fn probe_udp_exchange<F>(target: &str, payload: &[u8], timeout: Duration, validate: F) -> bool
where
    F: Fn(&[u8]) -> bool,
{
    let Ok(addrs) = target.to_socket_addrs() else {
        return false;
    };
    for addr in addrs {
        let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let Ok(sock) = UdpSocket::bind(bind_addr) else {
            continue;
        };
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));
        if sock.connect(addr).is_err() || sock.send(payload).is_err() {
            continue;
        }
        let mut buf = [0u8; 512];
        if let Ok(n) = sock.recv(&mut buf) {
            if validate(&buf[..n]) {
                return true;
            }
        }
    }
    false
}

fn write_status_atomic(path: &std::path::Path, content: &str) -> Result<(), VpnError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| VpnError::IoError(e.to_string()))?;
        }
    }
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("egress_probe.json"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    std::fs::write(&tmp_path, format!("{content}\n"))
        .map_err(|e| VpnError::IoError(e.to_string()))?;
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        VpnError::IoError(e.to_string())
    })
}

fn cmd_probe_boundary(args: &[String]) -> Result<(), VpnError> {
    let cfg = parse_probe_boundary_args(args)?;
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let dns_txid = [0x13, 0x37];
    let dns_req = build_dns_a_query_example_com(dns_txid);
    let stun_txid = [0x42, 0x56, 0x50, 0x4E, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let stun_req = build_stun_binding_request(stun_txid);

    let tcp_ipv4 = probe_tcp_connect_ok(&cfg.tcp_target, timeout);
    let udp_dns_ok = probe_udp_exchange(&cfg.dns_target, &dns_req, timeout, |r| {
        is_valid_dns_reply(r, dns_txid)
    });
    let udp_stun_ok = probe_udp_exchange(&cfg.stun_target, &stun_req, timeout, |r| {
        is_valid_stun_reply(r, stun_txid)
    });

    let json = format_boundary_probe_json(tcp_ipv4, udp_dns_ok, udp_stun_ok);
    if let Some(ref path) = cfg.write_status {
        write_status_atomic(path, &json)?;
    }
    println!("{json}");
    Ok(())
}






fn parse_connect_args(args: &[String]) -> Result<(String, String, String), VpnError> {
    let mut pass = env::var("BLINDVPN_PASS").ok().filter(|s| !s.trim().is_empty());
    let mut bind = "127.0.0.1:1080".to_string();
    let mut relay = DEFAULT_LIVE_RELAY_WSS_URL.to_string();
    let mut i = 2usize;
    while i < args.len() {
        let arg = args.get(i).map(String::as_str).unwrap_or("");
        if arg == "--pass" {
            let Some(v) = args.get(i + 1) else {
                return Err(VpnError::InvalidInput);
            };
            pass = Some(v.clone());
            i += 2;
            continue;
        } else if arg == "--bind" {
            let Some(v) = args.get(i + 1) else {
                return Err(VpnError::InvalidInput);
            };
            bind = v.clone();
            i += 2;
            continue;
        } else if arg == "--relay" {
            let Some(v) = args.get(i + 1) else {
                return Err(VpnError::InvalidInput);
            };
            relay = v.clone();
            i += 2;
            continue;
        }
        i += 1;
    }
    let Some(token) = pass.filter(|s| !s.trim().is_empty()) else {
        eprintln!("Usage: blindvpn connect --pass <bp1_...> [--bind 127.0.0.1:1080] [--relay {DEFAULT_LIVE_RELAY_WSS_URL}]");
        return Err(VpnError::AuthFailed);
    };
    Ok((bind, relay, token))
}


fn cmd_connect(args: &[String]) -> Result<(), VpnError> {
    let (bind, relay, pass) = parse_connect_args(args)?;
    println!("BlindVPN persistent SOCKS5 -> WSS daemon listening on {bind} -> {relay}");
    serve_socks5_wss_daemon(&bind, &relay, &pass)
}





fn decode_hex_32(raw: &str) -> Result<[u8; 32], VpnError> {
    let bytes = hex_decode(raw.trim())?;
    if bytes.len() != 32 {
        return Err(VpnError::InvalidLength);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    if out.iter().all(|&b| b == 0) {
        return Err(VpnError::InvalidInput);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct L3ConnectCliArgs {
    pass: Option<String>,
    pass_stdin: bool,
    api_base: String,
    endpoint: Option<String>,
    server_pub: Option<String>,
    pq_psk: Option<String>,
    token_hex: Option<String>,
    iface: String,
    no_routes: bool,
    probe_only: bool,
    kill_switch: KillSwitchMode,
}

fn parse_l3_connect_args(args: &[String]) -> Result<L3ConnectCliArgs, VpnError> {
    let mut pass = env::var("BLINDVPN_PASS")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let mut pass_stdin = false;
    let mut api_base = env::var("BLINDVPN_API_BASE")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DESKTOP_API_BASE.to_owned());
    let mut endpoint: Option<String> = None;
    let mut server_pub: Option<String> = None;
    let mut pq_psk: Option<String> = None;
    let mut token_hex: Option<String> = None;
    let mut iface = DEFAULT_TUN_IFACE.to_owned();
    let mut no_routes = false;
    let mut probe_only = false;
    let mut kill_switch = KillSwitchMode::Off;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--pass" => {
                let v = args.get(i + 1).ok_or(VpnError::InvalidInput)?;
                pass = Some(v.trim().to_owned());
                i += 2;
            }
            "--pass-stdin" => {
                pass_stdin = true;
                i += 1;
            }
            "--api-base" => {
                let v = args.get(i + 1).ok_or(VpnError::InvalidInput)?;
                api_base = v.trim().trim_end_matches('/').to_owned();
                i += 2;
            }
            "--endpoint" => {
                let v = args.get(i + 1).ok_or(VpnError::InvalidInput)?;
                endpoint = Some(v.trim().to_owned());
                i += 2;
            }
            "--server-pub" => {
                let v = args.get(i + 1).ok_or(VpnError::InvalidInput)?;
                server_pub = Some(v.trim().to_owned());
                i += 2;
            }
            "--pq-psk" => {
                let v = args.get(i + 1).ok_or(VpnError::InvalidInput)?;
                pq_psk = Some(v.trim().to_owned());
                i += 2;
            }
            "--token" => {
                let v = args.get(i + 1).ok_or(VpnError::InvalidInput)?;
                token_hex = Some(v.trim().to_owned());
                i += 2;
            }
            "--iface" => {
                let v = args.get(i + 1).ok_or(VpnError::InvalidInput)?;
                if v.trim().is_empty() || v.len() > 15 {
                    return Err(VpnError::InvalidInput);
                }
                iface = v.trim().to_owned();
                i += 2;
            }
            "--no-routes" => {
                no_routes = true;
                i += 1;
            }
            "--probe-only" => {
                probe_only = true;
                i += 1;
            }
            "--kill-switch" => {
                let v = args.get(i + 1).ok_or(VpnError::InvalidInput)?;
                kill_switch = KillSwitchMode::parse_str(v)?;
                i += 2;
            }
            "--strict-lockdown" => {
                kill_switch = KillSwitchMode::StrictLockdown;
                i += 1;
            }
            _ => return Err(VpnError::InvalidInput),
        }
    }

    if pass_stdin {
        // Lock privileged --pass-stdin mode to the canonical BlindVPN gateway URL.
        api_base = DEFAULT_DESKTOP_API_BASE.to_owned();
    }

    let has_direct = endpoint.is_some()
        && server_pub.is_some()
        && pq_psk.is_some()
        && token_hex.is_some();
    if !has_direct && !pass_stdin && pass.as_deref().unwrap_or("").is_empty() {
        return Err(VpnError::InvalidInput);
    }
    Ok(L3ConnectCliArgs {
        pass,
        pass_stdin,
        api_base,
        endpoint,
        server_pub,
        pq_psk,
        token_hex,
        iface,
        no_routes,
        probe_only,
        kill_switch,
    })
}

fn resolve_l3_client_config(cli: &L3ConnectCliArgs) -> Result<L3ClientConfig, VpnError> {
    let (ep_str, spub_hex, psk_hex, tok_hex) = if let (Some(ep), Some(sp), Some(pk), Some(tk)) = (
        cli.endpoint.as_ref(),
        cli.server_pub.as_ref(),
        cli.pq_psk.as_ref(),
        cli.token_hex.as_ref(),
    ) {
        (ep.clone(), sp.clone(), pk.clone(), tk.clone())
    } else {
        let pass = cli.pass.as_deref().ok_or(VpnError::InvalidInput)?;
        let payload = format!("{{\"pass\":\"{}\"}}", pass.replace('\\', "\\\\").replace('"', "\\\""));
        let (status, body) = proxy_gateway_post(&cli.api_base, "/vpn/api/l3/provision", &payload);
        if !status.starts_with("200") {
            return Err(VpnError::IoError(format!("L3 provision rejected ({status}): {body}")));
        }
        let ep = cli
            .endpoint
            .clone()
            .or_else(|| json_str_field(&body, "udp_endpoint"))
            .ok_or(VpnError::InvalidInput)?;
        let sp = json_str_field(&body, "server_pub_hex").ok_or(VpnError::InvalidInput)?;
        let pk = json_str_field(&body, "pq_psk_hex").ok_or(VpnError::InvalidInput)?;
        let tk = json_str_field(&body, "blind_pass_hex").ok_or(VpnError::InvalidInput)?;
        (ep, sp, pk, tk)
    };
    let resolved_addr = ep_str
        .to_socket_addrs()
        .map_err(|e| VpnError::IoError(e.to_string()))?
        .next()
        .ok_or(VpnError::InvalidInput)?;
    let server_pub = decode_hex_32(&spub_hex)?;
    let pq_psk = decode_hex_32(&psk_hex)?;
    let tok_bytes = hex_decode(&tok_hex)?;
    let blind_pass = BlindPassToken::from_bytes(&tok_bytes)?;
    let mut cfg = L3ClientConfig::new(resolved_addr.to_string(), server_pub, pq_psk, blind_pass);
    cfg.tun_iface = cli.iface.clone();
    #[cfg(target_os = "linux")]
    {
        cfg.udp_socket_tuner = Some(tun_linux::tune_udp_socket_buffers);
    }
    #[cfg(target_os = "macos")]
    {
        cfg.udp_socket_tuner = Some(tun_macos::tune_udp_socket_buffers);
    }
    #[cfg(target_os = "windows")]
    {
        cfg.udp_socket_tuner = Some(tun_windows::tune_udp_socket_buffers);
    }
    Ok(cfg)
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn spawn_stdin_eof_watcher(
    stdin_reader: Option<std::io::BufReader<std::io::Stdin>>,
    stop: &'static std::sync::atomic::AtomicBool,
) {
    use std::io::Read;
    use std::sync::atomic::Ordering;
    if let Some(mut reader) = stdin_reader {
        let _ = std::thread::spawn(move || {
            let mut sink = [0u8; 64];
            loop {
                match reader.read(&mut sink) {
                    Ok(0) => {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });
    }
}

/// Formats the single-line `BLINDVPN_L3_READY` sentinel with dual-stack addresses and kill-switch mode.
fn format_l3_ready_line(
    iface: &str,
    ip_s: &str,
    ip6_s: &str,
    dns_s: &str,
    dns6_s: &str,
    mtu: u16,
    session_id: u64,
    kill_switch: KillSwitchMode,
) -> String {
    format!(
        "{L3_READY_SENTINEL}iface={iface} ip={ip_s} ipv6={ip6_s} dns={dns_s} dns6={dns6_s} mtu={mtu} session_id={session_id} kill_switch={}",
        kill_switch.as_str()
    )
}

fn cmd_l3_connect(args: &[String]) -> Result<(), VpnError> {
    use std::io::BufRead;
    let _ = blindvpn::chacha_poly::register_chacha20_xor_backend(chacha_simd::chacha20_xor_simd);
    let mut cli = parse_l3_connect_args(args)?;
    let mut stdin_reader = if cli.pass_stdin {
        let mut reader = std::io::BufReader::new(std::io::stdin());
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| VpnError::IoError(e.to_string()))?;
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let pass_tok = parts.next().unwrap_or("");
        if !pass_tok.starts_with("bp1_") {
            return Err(VpnError::InvalidInput);
        }
        cli.pass = Some(pass_tok.to_owned());
        if let Some(ep) = parts.next() {
            if !ep.is_empty() && cli.endpoint.is_none() {
                cli.endpoint = Some(ep.to_owned());
            }
        }
        Some(reader)
    } else {
        None
    };
    let cfg = resolve_l3_client_config(&cli)?;
    let endpoint_str = cfg.server_addr.clone();
    let t0 = Instant::now();
    let mut client = L3UdpClient::connect(cfg)?;
    let hs_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let params = client.params();
    let session_id = client.stats().session_id;
    let ip_s = Ipv4Addr::from(params.assigned_ipv4).to_string();
    let ip6_s = format_ipv6(params.assigned_ipv6());
    let dns_s = Ipv4Addr::from(params.dns_ipv4).to_string();
    let dns6_s = format_ipv6(params.dns_ipv6());
    let ks_str = cli.kill_switch.as_str();
    if cli.probe_only {
        println!(
            "{{\"ok\":true,\"endpoint\":\"{endpoint_str}\",\"session_id\":{session_id},\"assigned_ipv4\":\"{ip_s}\",\"assigned_ipv6\":\"{ip6_s}\",\"dns_ipv4\":\"{dns_s}\",\"dns_ipv6\":\"{dns6_s}\",\"kill_switch\":\"{ks_str}\",\"mtu\":{},\"chacha_simd\":\"{}\",\"handshake_ms\":{hs_ms:.2}}}",
            params.mtu,
            chacha_simd::simd_backend_name(),
        );
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        use blindvpn::vpn_l3_client::{apply_linux_tun_routes, LinuxTunNetConfig};
        use std::io::Write;

        let mut tun = tun_linux::LinuxKernelTun::open(&cli.iface)
            .map_err(|e| VpnError::IoError(format!("open TUN {} failed: {e}", cli.iface)))?;
        let ep_sa: SocketAddr = endpoint_str.parse().map_err(|_| VpnError::InvalidInput)?;
        let route_guard = if cli.no_routes {
            None
        } else {
            let mut net_cfg = LinuxTunNetConfig::from_session(
                &cli.iface,
                &ep_sa.ip().to_string(),
                ep_sa.port(),
                &params,
            );
            net_cfg.kill_switch_mode = cli.kill_switch;
            Some(apply_linux_tun_routes(&net_cfg)?)
        };
        let stop = tun_linux::install_shutdown_signal_handlers();
        spawn_stdin_eof_watcher(stdin_reader.take(), stop);
        println!(
            "{}",
            format_l3_ready_line(
                &cli.iface,
                &ip_s,
                &ip6_s,
                &dns_s,
                &dns6_s,
                params.mtu,
                session_id,
                cli.kill_switch,
            )
        );
        let _ = std::io::stdout().flush();
        let mut batch = LinuxUdpBatchDriver::new();
        let run_res = client.run_with_batch(&mut tun, &mut batch, stop);
        drop(route_guard);
        if let Err(ref e) = run_res {
            eprintln!("blindvpn l3-connect exited with error: {e:?}");
        }
        let _ = run_res?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        use blindvpn::vpn_l3_proto::L3PacketIo;
        use blindvpn::vpn_l3_windows::{apply_windows_tun_routes, WindowsTunNetConfig};
        use std::io::Write;

        let iface_req = if cli.iface == DEFAULT_TUN_IFACE {
            "BlindVPN".to_owned()
        } else {
            cli.iface.clone()
        };
        let mut tun = tun_windows::WindowsWintun::open(&iface_req)
            .map_err(|e| VpnError::IoError(format!("open Wintun {iface_req} failed: {e}")))?;
        let actual_iface = tun.iface_name().to_owned();
        let ep_sa: SocketAddr = endpoint_str.parse().map_err(|_| VpnError::InvalidInput)?;
        let route_guard = if cli.no_routes {
            None
        } else {
            let mut net_cfg = WindowsTunNetConfig::from_session(
                &actual_iface,
                &ep_sa.ip().to_string(),
                ep_sa.port(),
                &params,
            );
            net_cfg.kill_switch_mode = cli.kill_switch;
            Some(apply_windows_tun_routes(&net_cfg)?)
        };
        let stop = tun_windows::install_shutdown_signal_handlers();
        spawn_stdin_eof_watcher(stdin_reader.take(), stop);
        println!(
            "{}",
            format_l3_ready_line(
                &actual_iface,
                &ip_s,
                &ip6_s,
                &dns_s,
                &dns6_s,
                params.mtu,
                session_id,
                cli.kill_switch,
            )
        );
        let _ = std::io::stdout().flush();
        let run_res = client.run(&mut tun, stop);
        drop(route_guard);
        if let Err(ref e) = run_res {
            eprintln!("blindvpn l3-connect exited with error: {e:?}");
        }
        let _ = run_res?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        use blindvpn::vpn_l3_macos::{apply_macos_tun_routes, MacosTunNetConfig};
        use blindvpn::vpn_l3_proto::L3PacketIo;
        use std::io::Write;

        let mut tun = tun_macos::MacosKernelTun::open()
            .map_err(|e| VpnError::IoError(format!("open macOS utun failed: {e}")))?;
        let actual_iface = tun.iface_name().to_owned();
        let ep_sa: SocketAddr = endpoint_str.parse().map_err(|_| VpnError::InvalidInput)?;
        let route_guard = if cli.no_routes {
            None
        } else {
            let mut net_cfg = MacosTunNetConfig::from_session_params(
                &actual_iface,
                &ep_sa.ip().to_string(),
                ep_sa.port(),
                &params,
            );
            net_cfg.kill_switch_mode = cli.kill_switch;
            Some(apply_macos_tun_routes(&net_cfg)?)
        };
        let stop = tun_macos::install_shutdown_signal_handlers();
        spawn_stdin_eof_watcher(stdin_reader.take(), stop);
        println!(
            "{}",
            format_l3_ready_line(
                &actual_iface,
                &ip_s,
                &ip6_s,
                &dns_s,
                &dns6_s,
                params.mtu,
                session_id,
                cli.kill_switch,
            )
        );
        let _ = std::io::stdout().flush();
        let run_res = client.run(&mut tun, stop);
        drop(route_guard);
        if let Err(ref e) = run_res {
            eprintln!("blindvpn l3-connect exited with error: {e:?}");
        }
        let _ = run_res?;
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (
            &mut client,
            cli.no_routes,
            cli.kill_switch,
            &ip_s,
            &ip6_s,
            &dns_s,
            &dns6_s,
            ks_str,
            stdin_reader.take(),
        );
        Err(VpnError::UnsupportedPlatform)
    }
}


fn cmd_update() -> Result<(), VpnError> {
    cleanup_stale_old_binary();
    let Some(artifact) = platform_artifact_name() else {
        eprintln!("blindvpn update: binary auto-update is not supported on this platform");
        return Err(VpnError::UnsupportedPlatform);
    };
    let api_base = env::var("BLINDVPN_API_BASE")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DESKTOP_API_BASE.to_owned());
    let dl_base = downloads_base_from_api_base(&api_base).map_err(|_| VpnError::InvalidInput)?;
    let exe = env::current_exe().map_err(|e| VpnError::IoError(e.to_string()))?;
    let chk = check_for_update_at(&dl_base, &exe, artifact);
    if let Some(err) = chk.error {
        return Err(VpnError::IoError(err));
    }
    if !chk.update_available {
        println!(
            "BlindVPN is already up to date (artifact={artifact}, sha256={}).",
            chk.current_sha256
        );
        return Ok(());
    }
    println!("Updating BlindVPN ({artifact}) from {dl_base} ...");
    let applied = apply_verified_update_to_path(
        &dl_base,
        &exe,
        artifact,
        Some(&chk.latest_sha256),
        true,
    )
    .map_err(VpnError::IoError)?;
    if applied.updated {
        println!(
            "BlindVPN updated successfully (artifact={artifact}, sha256={}).",
            applied.sha256
        );
    } else {
        println!(
            "BlindVPN is already up to date (artifact={artifact}, sha256={}).",
            applied.sha256
        );
    }
    Ok(())
}

fn launch_maat_native_desktop() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        native_win32::run_native_win32_desktop()
    }
    #[cfg(target_os = "macos")]
    {
        native_macos::run_native_macos_desktop()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        blindvpn::maat_native_x11::run_native_x11_desktop()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
    {
        Err("unsupported_os".to_owned())
    }
}



#[cfg(target_os = "windows")]
fn attach_parent_console_for_cli() {
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        return match launch_maat_native_desktop() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("blindvpn error: {e}"); ExitCode::FAILURE }
        };
    }
    #[cfg(target_os = "windows")]
    if args[1] != "desktop" {
        attach_parent_console_for_cli();
    }
    let res = match args[1].as_str() {
        "selftest" => cmd_selftest(),
        "update" => cmd_update(),
        "keygen" => { cmd_keygen(); Ok(()) }
        "gen-config" => {
            if args.len() < 3 {
                eprintln!("Usage: blindvpn gen-config <linux|macos|windows|android|ios|openwrt|freebsd>");
                Err(VpnError::InvalidInput)
            } else {
                cmd_gen_config(&args[2])
            }
        }
        "desktop" => launch_maat_native_desktop().map_err(VpnError::IoError),
        "l3-connect" => cmd_l3_connect(&args),
        "connect" => cmd_connect(&args),
        "probe-boundary" => cmd_probe_boundary(&args),
        _ => {
            eprintln!("Usage: blindvpn <desktop|l3-connect|connect|selftest|update|probe-boundary|keygen|gen-config <os>>");
            Err(VpnError::InvalidInput)
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => { eprintln!("blindvpn error: {e}"); ExitCode::FAILURE }
    }
}

#[cfg(test)]
mod tests {
    use super::{cmd_selftest, default_profile, parse_connect_args, parse_l3_connect_args};

    #[test]
    fn client_selftest_and_cli_parsers_pass() {
        cmd_selftest().expect("selftest passes");
        let prof = default_profile();
        assert_eq!(prof.interface_name, "bvpn0");
        let c_args: Vec<String> = vec![
            "blindvpn".into(), "connect".into(), "--pass".into(), "bp1_test".into(),
            "--bind".into(), "127.0.0.1:1089".into(), "--relay".into(), "wss://blindlabs.ai/vpn/api/relay".into(),
        ];
        let (bind, relay, pass) = parse_connect_args(&c_args).expect("parse connect");
        assert_eq!(bind, "127.0.0.1:1089");
        assert_eq!(pass, "bp1_test");
        assert_ne!(bind, relay);
        let l3_args: Vec<String> = vec![
            "blindvpn".into(), "l3-connect".into(), "--pass".into(), "bp1_test".into(), "--kill-switch".into(), "standard".into(),
        ];
        let l3 = parse_l3_connect_args(&l3_args).expect("parse l3-connect");
        assert_eq!(l3.pass.as_deref(), Some("bp1_test"));
    }
}
