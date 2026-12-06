#![forbid(unsafe_code)]

//! BlindVPN Layer-3 UDP TUN Client (`:51820`), Atomic Linux `nftables`
//! Kill-Switch, DNS Routing, and RAII Route Rollback Guard.
//!
//! Pure 7-bit ASCII, zero external crates, `#![forbid(unsafe_code)]`.

use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

use crate::udp_batch::csprng_fill;
use crate::boundary_fsm::{
    classify_std_io_error, BoundaryEvent, BoundarySnapshot, IoFaultClass, L3BoundaryFsm,
};
use crate::handshake::{BlindPassToken, HandshakeInitiator, SessionKeys};
use crate::l3_downlink_qos::L3FlowFairPacer;
use crate::l3_erasure_fec::L3ErasureFecReceiver;
use crate::vpn_l3_proto::{
    decode_handshake_resp, encode_handshake_init, encode_keepalive_frame,
    format_ipv6, ip_packet_version, open_l3_wire_packet_into, tun_ipv6_from_ipv4, KillSwitchMode,
    L3PacketIo, L3SessionParams, DEFAULT_CLIENT_DNS_IPV4, DEFAULT_L3_MTU, DEFAULT_L3_UDP_PORT,
    DEFAULT_TUN_IFACE, HANDSHAKE_RESP_WIRE_LEN, MAX_L3_PACKET_LEN,
};
use crate::udp_batch::{L3UdpBatchDriver, StdUdpSingleDriver};
use crate::wire_packet::{
    seal_wire_packet_into, ReplayWindow1024, FLAG_FEC_SHARD, MSG_DATA, MSG_KEEPALIVE,
    WIRE_HEADER_LEN,
};
use crate::VpnError;

/// Wall-clock jump threshold detecting OS sleep/wake (macOS `Instant` pauses during sleep).
const SLEEP_WAKE_WALL_JUMP_THRESHOLD: Duration = Duration::from_secs(10);

/// Default interval between authenticated Layer-3 keepalive datagrams.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// Default total timeout waiting for `HandshakeResp` over UDP.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default UDP socket poll timeout in the bidirectional TUN pump loop.
pub const DEFAULT_IO_POLL_TIMEOUT: Duration = Duration::from_millis(5);

const MAX_TUN_DRAIN_PER_TICK: usize = 64;
const MAX_UDP_DRAIN_PER_TICK: usize = 256;
const WIRE_OVERHEAD_RESERVE: usize = WIRE_HEADER_LEN + 128;
const ROAM_REBIND_COOLDOWN: Duration = Duration::from_secs(2);
const ROAM_RX_SILENCE_THRESHOLD: Duration = Duration::from_secs(12);

/// Returns `true` for UDP socket errors caused by an interface/IP switch
/// (Wi-Fi <-> 5G hotspot or DHCP renewal) that can be recovered by rebinding
/// a fresh unconnected UDP socket without tearing down the authenticated session.
pub fn is_roamable_udp_err(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused | ErrorKind::AddrNotAvailable
    ) {
        return true;
    }
    matches!(
        err.raw_os_error(),
        Some(49 | 50 | 51 | 65 | 99 | 100 | 101 | 113 | 10049 | 10050 | 10051 | 10065)
    )
}

fn bind_unconnected_udp(server_sa: SocketAddr, nonblocking: bool) -> Result<UdpSocket, VpnError> {
    let bind_addr = match server_sa {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| VpnError::IoError(e.to_string()))?;
    if nonblocking {
        sock.set_nonblocking(true)
            .map_err(|e| VpnError::IoError(e.to_string()))?;
    }
    Ok(sock)
}

fn try_io_with_brake<F>(fsm: &mut L3BoundaryFsm, mut op: F) -> Result<(bool, bool), VpnError>
where
    F: FnMut() -> std::io::Result<usize>,
{
    match op() {
        Ok(_) => {
            fsm.record_io_ok();
            Ok((true, false))
        }
        Err(e) if classify_std_io_error(&e) == IoFaultClass::TransientBackpressure => {
            let decision = fsm.on_transient_io();
            if decision.should_yield {
                std::thread::yield_now();
                match op() {
                    Ok(_) => {
                        fsm.record_io_ok();
                        Ok((true, false))
                    }
                    Err(e2) if classify_std_io_error(&e2) == IoFaultClass::TransientBackpressure => {
                        let retry_decision = fsm.on_transient_io();
                        Ok((false, retry_decision.brake_tripped))
                    }
                    Err(e2) => {
                        fsm.step(BoundaryEvent::FatalIoFault);
                        Err(VpnError::IoError(e2.to_string()))
                    }
                }
            } else {
                Ok((false, decision.brake_tripped))
            }
        }
        Err(e) => {
            fsm.step(BoundaryEvent::FatalIoFault);
            Err(VpnError::IoError(e.to_string()))
        }
    }
}

/// Configuration for the Layer-3 UDP TUN VPN client.
#[derive(Debug, Clone)]
pub struct L3ClientConfig {
    pub server_addr: String,
    pub server_static_pub: [u8; 32],
    pub pq_psk: [u8; 32],
    pub blind_pass: BlindPassToken,
    pub client_ephemeral_secret: Option<[u8; 32]>,
    pub tun_iface: String,
    pub keepalive_interval: Duration,
    pub handshake_timeout: Duration,
    pub io_poll_timeout: Duration,
    pub udp_socket_tuner: Option<fn(&UdpSocket)>,
}

impl L3ClientConfig {
    pub fn new(
        server_addr: String,
        server_static_pub: [u8; 32],
        pq_psk: [u8; 32],
        blind_pass: BlindPassToken,
    ) -> Self {
        Self {
            server_addr,
            server_static_pub,
            pq_psk,
            blind_pass,
            client_ephemeral_secret: None,
            tun_iface: DEFAULT_TUN_IFACE.to_owned(),
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            io_poll_timeout: DEFAULT_IO_POLL_TIMEOUT,
            udp_socket_tuner: None,
        }
    }
}

/// Runtime counters and negotiated parameters for an active L3 UDP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3ClientStats {
    pub session_id: u64,
    pub assigned_ipv4: [u8; 4],
    pub dns_ipv4: [u8; 4],
    pub mtu: u16,
    pub tun_packets_tx: u64,
    pub tun_packets_rx: u64,
    pub keepalives_tx: u64,
    pub keepalives_rx: u64,
    pub auth_failures: u64,
    pub replay_drops: u64,
    pub bad_frames: u64,
    pub tun_write_drops: u64,
    pub udp_send_drops: u64,
    pub roaming_rebinds: u64,
    pub rehandshakes: u64,
}

/// Active authenticated Layer-3 UDP client session (`BVPN0001`).
pub struct L3UdpClient {
    socket: UdpSocket,
    server_sa: SocketAddr,
    udp_socket_tuner: Option<fn(&UdpSocket)>,
    server_static_pub: [u8; 32],
    pq_psk: [u8; 32],
    blind_pass: BlindPassToken,
    handshake_timeout: Duration,
    keys: SessionKeys,
    params: L3SessionParams,
    tx_counter: u64,
    rx_replay: ReplayWindow1024,
    keepalive_interval: Duration,
    idle_sleep: Duration,
    last_tx: Instant,
    last_rx: Instant,
    last_roam_attempt: Instant,
    last_wall_clock: SystemTime,
    roam_attempts_since_rx: u32,
    epoch: Instant,
    tx_scratch: Vec<u8>,
    rx_scratch: Vec<u8>,
    qos_scratch: Vec<u8>,
    uplink_pacer: L3FlowFairPacer,
    fec_rx: L3ErasureFecReceiver,
    fec_out: Vec<Vec<u8>>,
    stats: L3ClientStats,
    boundary_fsm: L3BoundaryFsm,
}

impl L3UdpClient {
    /// Performs the X25519 + PQ-PSK + `BlindPassToken` handshake over UDP and
    /// returns an authenticated session ready to pump L3 IP packets.
    pub fn connect(cfg: L3ClientConfig) -> Result<Self, VpnError> {
        let server_sa: SocketAddr = cfg
            .server_addr
            .parse()
            .map_err(|_| VpnError::InvalidInput)?;
        let socket = bind_unconnected_udp(server_sa, false)?;
        if let Some(tuner) = cfg.udp_socket_tuner {
            tuner(&socket);
        }

        let eph_secret = match cfg.client_ephemeral_secret {
            Some(sec) => sec,
            None => generate_ephemeral_secret()?,
        };
        let blind_pass_saved = cfg.blind_pass.clone();
        let initiator = HandshakeInitiator::new(
            eph_secret,
            cfg.server_static_pub,
            cfg.pq_psk,
            cfg.blind_pass,
        );
        let init_msg = initiator.build_init()?;
        let init_wire = encode_handshake_init(&init_msg);

        let hs_timeout = if cfg.handshake_timeout.is_zero() {
            Duration::from_millis(50)
        } else {
            cfg.handshake_timeout
        };
        let step_wait = Duration::from_millis(200).min(hs_timeout);
        socket
            .set_read_timeout(Some(step_wait))
            .map_err(|e| VpnError::IoError(e.to_string()))?;

        let deadline = Instant::now() + hs_timeout;
        let mut last_send = Instant::now() - Duration::from_secs(1);
        let mut resp_buf = [0u8; 256];

        let (resp_msg, params) = loop {
            if last_send.elapsed() >= Duration::from_millis(250) {
                socket
                    .send_to(&init_wire, server_sa)
                    .map_err(|e| VpnError::IoError(e.to_string()))?;
                last_send = Instant::now();
            }
            match socket.recv_from(&mut resp_buf) {
                Ok((n, from)) if from == server_sa && n == HANDSHAKE_RESP_WIRE_LEN => {
                    if let Ok(decoded) = decode_handshake_resp(&resp_buf[..n]) {
                        break decoded;
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(VpnError::IoError(e.to_string())),
            }
            if Instant::now() >= deadline {
                return Err(VpnError::HandshakeFailed);
            }
        };

        let keys = initiator.complete(&resp_msg)?;
        socket
            .set_nonblocking(true)
            .map_err(|e| VpnError::IoError(e.to_string()))?;

        let keepalive_interval = if cfg.keepalive_interval.is_zero() {
            DEFAULT_KEEPALIVE_INTERVAL
        } else {
            cfg.keepalive_interval
        };
        let idle_sleep = if cfg.io_poll_timeout.is_zero() {
            Duration::from_micros(500)
        } else {
            cfg.io_poll_timeout.min(Duration::from_micros(500))
        };

        let stats = L3ClientStats {
            session_id: keys.session_id,
            assigned_ipv4: params.assigned_ipv4,
            dns_ipv4: params.dns_ipv4,
            mtu: params.mtu,
            tun_packets_tx: 0,
            tun_packets_rx: 0,
            keepalives_tx: 0,
            keepalives_rx: 0,
            auth_failures: 0,
            replay_drops: 0,
            bad_frames: 0,
            tun_write_drops: 0,
            udp_send_drops: 0,
            roaming_rebinds: 0,
            rehandshakes: 0,
        };

        let mut boundary_fsm = L3BoundaryFsm::new();
        boundary_fsm.step(BoundaryEvent::HandshakeOk);
        let now = Instant::now();

        Ok(Self {
            socket,
            server_sa,
            udp_socket_tuner: cfg.udp_socket_tuner,
            server_static_pub: cfg.server_static_pub,
            pq_psk: cfg.pq_psk,
            blind_pass: blind_pass_saved,
            handshake_timeout: hs_timeout,
            keys,
            params,
            tx_counter: 1,
            rx_replay: ReplayWindow1024::new(),
            keepalive_interval,
            idle_sleep,
            last_tx: now,
            last_rx: now,
            last_roam_attempt: now,
            last_wall_clock: SystemTime::now(),
            roam_attempts_since_rx: 0,
            epoch: now,
            tx_scratch: Vec::with_capacity(MAX_L3_PACKET_LEN + WIRE_OVERHEAD_RESERVE),
            rx_scratch: Vec::with_capacity(MAX_L3_PACKET_LEN + WIRE_OVERHEAD_RESERVE),
            qos_scratch: Vec::with_capacity(MAX_L3_PACKET_LEN),
            uplink_pacer: L3FlowFairPacer::new(),
            fec_rx: L3ErasureFecReceiver::new(),
            fec_out: Vec::with_capacity(4),
            stats,
            boundary_fsm,
        })
    }

    pub fn params(&self) -> L3SessionParams {
        self.params
    }

    pub fn stats(&self) -> &L3ClientStats {
        &self.stats
    }

    /// Returns the local UDP socket address currently bound by this client.
    pub fn local_addr(&self) -> Result<SocketAddr, VpnError> {
        self.socket
            .local_addr()
            .map_err(|e| VpnError::IoError(e.to_string()))
    }

    /// Returns the current [`BoundarySnapshot`] for this L3 UDP session.
    pub fn boundary_snapshot(&self) -> BoundarySnapshot {
        self.boundary_fsm.snapshot()
    }

    /// Rebinds a fresh unconnected UDP socket (preserving the authenticated
    /// session keys and counters) and sends an immediate authenticated keepalive
    /// so the server updates `peer_addr` in 1 RTT without re-handshaking.
    pub fn roam_socket(&mut self) -> Result<SocketAddr, VpnError> {
        let fresh = bind_unconnected_udp(self.server_sa, true)?;
        if let Some(tuner) = self.udp_socket_tuner {
            tuner(&fresh);
        }
        let new_local = fresh
            .local_addr()
            .map_err(|e| VpnError::IoError(e.to_string()))?;
        self.socket = fresh;
        self.last_roam_attempt = Instant::now();
        self.stats.roaming_rebinds = self.stats.roaming_rebinds.saturating_add(1);
        let _ = self.send_keepalive_no_roam();
        Ok(new_local)
    }

    /// Performs a fresh X25519 + PQ-PSK + `BlindPassToken` handshake on a newly
    /// bound UDP socket after OS sleep/wake or server session eviction, keeping
    /// the local TUN interface and killswitch continuously intact.
    pub fn rehandshake(&mut self) -> Result<u64, VpnError> {
        self.last_roam_attempt = Instant::now();
        let fresh = bind_unconnected_udp(self.server_sa, false)?;
        if let Some(tuner) = self.udp_socket_tuner {
            tuner(&fresh);
        }
        let eph_secret = generate_ephemeral_secret()?;
        let initiator = HandshakeInitiator::new(
            eph_secret,
            self.server_static_pub,
            self.pq_psk,
            self.blind_pass.clone(),
        );
        let init_msg = initiator.build_init()?;
        let init_wire = encode_handshake_init(&init_msg);
        let hs_budget = Duration::from_secs(3).min(self.handshake_timeout);
        let step_wait = Duration::from_millis(200).min(hs_budget);
        fresh
            .set_read_timeout(Some(step_wait))
            .map_err(|e| VpnError::IoError(e.to_string()))?;

        let deadline = Instant::now() + hs_budget;
        let mut last_send = Instant::now() - Duration::from_secs(1);
        let mut resp_buf = [0u8; 256];
        let (resp_msg, params) = loop {
            if last_send.elapsed() >= Duration::from_millis(250) {
                let _ = fresh.send_to(&init_wire, self.server_sa);
                last_send = Instant::now();
            }
            match fresh.recv_from(&mut resp_buf) {
                Ok((n, src)) if src == self.server_sa && n == HANDSHAKE_RESP_WIRE_LEN => {
                    if let Ok(decoded) = decode_handshake_resp(&resp_buf[..n]) {
                        break decoded;
                    }
                }
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                Err(e) => return Err(VpnError::IoError(e.to_string())),
            }
            if Instant::now() >= deadline {
                return Err(VpnError::HandshakeFailed);
            }
        };

        let keys = initiator.complete(&resp_msg)?;
        fresh
            .set_nonblocking(true)
            .map_err(|e| VpnError::IoError(e.to_string()))?;
        let now = Instant::now();
        let new_session_id = keys.session_id;
        self.socket = fresh;
        self.keys = keys;
        self.params = params;
        self.tx_counter = 1;
        self.rx_replay = ReplayWindow1024::new();
        self.last_tx = now;
        self.last_rx = now;
        self.last_roam_attempt = now;
        self.last_wall_clock = SystemTime::now();
        self.roam_attempts_since_rx = 0;
        self.stats.session_id = new_session_id;
        self.stats.assigned_ipv4 = params.assigned_ipv4;
        self.stats.dns_ipv4 = params.dns_ipv4;
        self.stats.mtu = params.mtu;
        self.stats.rehandshakes = self.stats.rehandshakes.saturating_add(1);
        self.boundary_fsm.record_io_ok();
        Ok(new_session_id)
    }

    fn try_roam_if_allowed(&mut self) -> bool {
        if self.last_roam_attempt.elapsed() < ROAM_REBIND_COOLDOWN {
            return false;
        }
        self.roam_socket().is_ok()
    }

    fn send_keepalive_no_roam(&mut self) -> Result<(), VpnError> {
        let frame = encode_keepalive_frame(&self.keys.tx_key, self.keys.session_id, self.tx_counter)?;
        self.tx_counter = self.tx_counter.saturating_add(1);
        match self.socket.send_to(&frame, self.server_sa) {
            Ok(_) => {
                self.boundary_fsm.record_io_ok();
                self.last_tx = Instant::now();
                self.stats.keepalives_tx = self.stats.keepalives_tx.saturating_add(1);
                Ok(())
            }
            Err(e)
                if classify_std_io_error(&e) == IoFaultClass::TransientBackpressure
                    || is_roamable_udp_err(&e) =>
            {
                let _ = self.boundary_fsm.on_transient_io();
                self.last_tx = Instant::now();
                self.stats.udp_send_drops = self.stats.udp_send_drops.saturating_add(1);
                Ok(())
            }
            Err(e) => {
                self.boundary_fsm.step(BoundaryEvent::FatalIoFault);
                Err(VpnError::IoError(e.to_string()))
            }
        }
    }

    pub fn send_keepalive(&mut self) -> Result<(), VpnError> {
        let frame = encode_keepalive_frame(&self.keys.tx_key, self.keys.session_id, self.tx_counter)?;
        self.tx_counter = self.tx_counter.saturating_add(1);
        match self.socket.send_to(&frame, self.server_sa) {
            Ok(_) => {
                self.boundary_fsm.record_io_ok();
                self.last_tx = Instant::now();
                self.stats.keepalives_tx = self.stats.keepalives_tx.saturating_add(1);
                Ok(())
            }
            Err(e) if classify_std_io_error(&e) == IoFaultClass::TransientBackpressure => {
                let _ = self.boundary_fsm.on_transient_io();
                self.last_tx = Instant::now();
                self.stats.udp_send_drops = self.stats.udp_send_drops.saturating_add(1);
                Ok(())
            }
            Err(e) if is_roamable_udp_err(&e) => {
                let _ = self.try_roam_if_allowed();
                self.last_tx = Instant::now();
                self.stats.udp_send_drops = self.stats.udp_send_drops.saturating_add(1);
                Ok(())
            }
            Err(e) => {
                self.boundary_fsm.step(BoundaryEvent::FatalIoFault);
                Err(VpnError::IoError(e.to_string()))
            }
        }
    }

    fn send_tx_scratch(&mut self) -> Result<(bool, bool), VpnError> {
        match self.socket.send_to(&self.tx_scratch, self.server_sa) {
            Ok(_) => {
                self.boundary_fsm.record_io_ok();
                Ok((true, false))
            }
            Err(e) if classify_std_io_error(&e) == IoFaultClass::TransientBackpressure => {
                let decision = self.boundary_fsm.on_transient_io();
                if decision.should_yield {
                    std::thread::yield_now();
                    match self.socket.send_to(&self.tx_scratch, self.server_sa) {
                        Ok(_) => {
                            self.boundary_fsm.record_io_ok();
                            Ok((true, false))
                        }
                        Err(e2)
                            if classify_std_io_error(&e2) == IoFaultClass::TransientBackpressure =>
                        {
                            let retry_decision = self.boundary_fsm.on_transient_io();
                            Ok((false, retry_decision.brake_tripped))
                        }
                        Err(e2) if is_roamable_udp_err(&e2) => {
                            let _ = self.try_roam_if_allowed();
                            Ok((false, true))
                        }
                        Err(e2) => {
                            self.boundary_fsm.step(BoundaryEvent::FatalIoFault);
                            Err(VpnError::IoError(e2.to_string()))
                        }
                    }
                } else {
                    Ok((false, decision.brake_tripped))
                }
            }
            Err(e) if is_roamable_udp_err(&e) => {
                if self.try_roam_if_allowed()
                    && self.socket.send_to(&self.tx_scratch, self.server_sa).is_ok()
                {
                    self.boundary_fsm.record_io_ok();
                    return Ok((true, false));
                }
                let _ = self.boundary_fsm.on_transient_io();
                Ok((false, true))
            }
            Err(e) => {
                self.boundary_fsm.step(BoundaryEvent::FatalIoFault);
                Err(VpnError::IoError(e.to_string()))
            }
        }
    }

    /// Runs one non-blocking UDP batch drain + TUN batch drain + keepalive check using `batch`.
    /// Returns `Ok(true)` if any packet was processed or `Ok(false)` when idle.
    pub fn pump_once_with_batch<B: L3UdpBatchDriver>(
        &mut self,
        tun: &mut dyn L3PacketIo,
        batch: &mut B,
    ) -> Result<bool, VpnError> {
        let mut progressed = false;

        // Drain nonblocking UDP RX first so downlink bursts never sit behind a TUN read timeout.
        let mut udp_total = 0usize;
        while udp_total < MAX_UDP_DRAIN_PER_TICK {
            match batch.recv_batch(&self.socket) {
                Ok(0) => break,
                Ok(count) => {
                    let mut brake_tripped = false;
                    for idx in 0..count {
                        let Some((dgram, from)) = batch.recv_packet(idx) else {
                            continue;
                        };
                        if from != self.server_sa {
                            self.stats.bad_frames = self.stats.bad_frames.saturating_add(1);
                            continue;
                        }
                        match open_l3_wire_packet_into(
                            &self.keys.rx_key,
                            dgram,
                            self.keys.session_id,
                            &mut self.rx_replay,
                            &mut self.rx_scratch,
                        ) {
                            Ok(hdr) => {
                                progressed = true;
                                self.last_rx = Instant::now();
                                self.roam_attempts_since_rx = 0;
                                match hdr.msg_type {
                                    MSG_DATA if (hdr.flags & FLAG_FEC_SHARD) != 0 => {
                                        self.fec_out.clear();
                                        if self
                                            .fec_rx
                                            .on_wire_payload(
                                                hdr.flags,
                                                &self.rx_scratch,
                                                &mut self.fec_out,
                                            )
                                            .is_ok()
                                        {
                                            for pkt in &self.fec_out {
                                                if ip_packet_version(pkt).is_some() {
                                                    let (wrote, tripped) = try_io_with_brake(
                                                        &mut self.boundary_fsm,
                                                        || tun.write_packet(pkt),
                                                    )?;
                                                    if wrote {
                                                        self.stats.tun_packets_rx =
                                                            self.stats.tun_packets_rx.saturating_add(1);
                                                    } else {
                                                        self.stats.tun_write_drops =
                                                            self.stats.tun_write_drops.saturating_add(1);
                                                    }
                                                    if tripped {
                                                        brake_tripped = true;
                                                        break;
                                                    }
                                                } else {
                                                    self.stats.bad_frames =
                                                        self.stats.bad_frames.saturating_add(1);
                                                }
                                            }
                                            if brake_tripped {
                                                break;
                                            }
                                        } else {
                                            self.stats.bad_frames =
                                                self.stats.bad_frames.saturating_add(1);
                                        }
                                    }
                                    MSG_DATA => {
                                        if ip_packet_version(&self.rx_scratch).is_some() {
                                            let (wrote, tripped) =
                                                try_io_with_brake(&mut self.boundary_fsm, || {
                                                    tun.write_packet(&self.rx_scratch)
                                                })?;
                                            if wrote {
                                                self.stats.tun_packets_rx =
                                                    self.stats.tun_packets_rx.saturating_add(1);
                                            } else {
                                                self.stats.tun_write_drops =
                                                    self.stats.tun_write_drops.saturating_add(1);
                                            }
                                            if tripped {
                                                brake_tripped = true;
                                                break;
                                            }
                                        } else {
                                            self.stats.bad_frames =
                                                self.stats.bad_frames.saturating_add(1);
                                        }
                                    }
                                    MSG_KEEPALIVE => {
                                        self.stats.keepalives_rx =
                                            self.stats.keepalives_rx.saturating_add(1);
                                    }
                                    _ => {
                                        self.stats.bad_frames =
                                            self.stats.bad_frames.saturating_add(1);
                                    }
                                }
                            }
                            Err(VpnError::AuthFailed) => {
                                self.stats.auth_failures =
                                    self.stats.auth_failures.saturating_add(1);
                            }
                            Err(VpnError::ReplayDetected) => {
                                self.stats.replay_drops =
                                    self.stats.replay_drops.saturating_add(1);
                            }
                            Err(_) => {
                                self.stats.bad_frames = self.stats.bad_frames.saturating_add(1);
                            }
                        }
                    }
                    udp_total = udp_total.saturating_add(count);
                    if brake_tripped {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    break;
                }
                Err(e)
                    if classify_std_io_error(&e) == IoFaultClass::TransientBackpressure
                        || is_roamable_udp_err(&e) =>
                {
                    self.stats.bad_frames = self.stats.bad_frames.saturating_add(1);
                    break;
                }
                Err(e) => {
                    self.boundary_fsm.step(BoundaryEvent::FatalIoFault);
                    return Err(VpnError::IoError(e.to_string()));
                }
            }
        }

        let mut tun_buf = [0u8; MAX_L3_PACKET_LEN];
        const QOS_MICRO_BATCH: usize = 32;
        let mut tun_total = 0usize;
        while tun_total < MAX_TUN_DRAIN_PER_TICK {
            let mut batch_enq = 0usize;
            while batch_enq < QOS_MICRO_BATCH && tun_total < MAX_TUN_DRAIN_PER_TICK {
                match tun.read_packet(&mut tun_buf) {
                    Ok(n) if n > 0 => {
                        let pkt = &tun_buf[..n];
                        if ip_packet_version(pkt).is_none() {
                            self.stats.bad_frames = self.stats.bad_frames.saturating_add(1);
                            continue;
                        }
                        let pkt_us = self.epoch.elapsed().as_micros() as u64;
                        let _ = self.uplink_pacer.enqueue(pkt, pkt_us);
                        batch_enq += 1;
                        tun_total += 1;
                    }
                    Ok(_) => break,
                    Err(e) if classify_std_io_error(&e) == IoFaultClass::TransientBackpressure => {
                        break;
                    }
                    Err(e) => {
                        self.boundary_fsm.step(BoundaryEvent::FatalIoFault);
                        return Err(VpnError::IoError(e.to_string()));
                    }
                }
            }
            let deq_us = self.epoch.elapsed().as_micros() as u64;
            let mut batch_deq = 0usize;
            let mut brake_tripped = false;
            while batch_deq < QOS_MICRO_BATCH {
                if self
                    .uplink_pacer
                    .dequeue_into(deq_us, &mut self.qos_scratch)
                    .is_none()
                {
                    break;
                }
                seal_wire_packet_into(
                    &self.keys.tx_key,
                    MSG_DATA,
                    0,
                    self.keys.session_id,
                    self.tx_counter,
                    &self.qos_scratch,
                    &mut self.tx_scratch,
                )?;
                self.tx_counter = self.tx_counter.saturating_add(1);
                if !batch.push_send(&self.tx_scratch, self.server_sa) {
                    let (sent, drops) = batch.flush_sends(&self.socket);
                    if sent > 0 {
                        self.last_tx = Instant::now();
                        self.boundary_fsm.record_io_ok();
                        self.stats.tun_packets_tx =
                            self.stats.tun_packets_tx.saturating_add(sent as u64);
                    }
                    if drops > 0 {
                        self.stats.udp_send_drops =
                            self.stats.udp_send_drops.saturating_add(drops as u64);
                        if self.boundary_fsm.on_transient_io().brake_tripped {
                            brake_tripped = true;
                        }
                    }
                    if !batch.push_send(&self.tx_scratch, self.server_sa) {
                        let (sent_one, tripped) = self.send_tx_scratch()?;
                        if sent_one {
                            self.last_tx = Instant::now();
                            self.stats.tun_packets_tx =
                                self.stats.tun_packets_tx.saturating_add(1);
                        } else {
                            self.stats.udp_send_drops =
                                self.stats.udp_send_drops.saturating_add(1);
                        }
                        if tripped {
                            brake_tripped = true;
                        }
                    }
                }
                progressed = true;
                batch_deq += 1;
                if brake_tripped {
                    break;
                }
            }
            if batch_deq > 0 {
                let (sent, drops) = batch.flush_sends(&self.socket);
                if sent > 0 {
                    self.last_tx = Instant::now();
                    self.boundary_fsm.record_io_ok();
                    self.stats.tun_packets_tx =
                        self.stats.tun_packets_tx.saturating_add(sent as u64);
                }
                if drops > 0 {
                    self.stats.udp_send_drops =
                        self.stats.udp_send_drops.saturating_add(drops as u64);
                    if self.boundary_fsm.on_transient_io().brake_tripped {
                        brake_tripped = true;
                    }
                }
            }
            if brake_tripped || (batch_enq == 0 && batch_deq == 0) {
                break;
            }
        }

        let wall_now = SystemTime::now();
        let woke_from_sleep = wall_now
            .duration_since(self.last_wall_clock)
            .is_ok_and(|gap| gap >= SLEEP_WAKE_WALL_JUMP_THRESHOLD);
        self.last_wall_clock = wall_now;

        if woke_from_sleep {
            let _ = self.roam_socket();
            self.roam_attempts_since_rx = self.roam_attempts_since_rx.saturating_add(1);
            progressed = true;
        } else if self.last_tx > self.last_rx
            && self.last_rx.elapsed() >= ROAM_RX_SILENCE_THRESHOLD
            && self.last_roam_attempt.elapsed() >= ROAM_REBIND_COOLDOWN
        {
            if self.roam_attempts_since_rx >= 1 {
                let _ = self.rehandshake();
            } else {
                let _ = self.roam_socket();
                self.roam_attempts_since_rx = self.roam_attempts_since_rx.saturating_add(1);
            }
            progressed = true;
        } else if self.last_tx.elapsed() >= self.keepalive_interval {
            self.send_keepalive()?;
            progressed = true;
        }

        Ok(progressed)
    }

    /// Runs one non-blocking TUN drain + one timed UDP drain + keepalive check.
    /// Returns `Ok(true)` if any packet was processed or `Ok(false)` when idle.
    pub fn pump_once(&mut self, tun: &mut dyn L3PacketIo) -> Result<bool, VpnError> {
        let mut single = StdUdpSingleDriver::new();
        self.pump_once_with_batch(tun, &mut single)
    }

    /// Pumps bidirectional L3 packets using an explicit `L3UdpBatchDriver` until `stop`.
    pub fn run_with_batch<B: L3UdpBatchDriver>(
        &mut self,
        tun: &mut dyn L3PacketIo,
        batch: &mut B,
        stop: &AtomicBool,
    ) -> Result<L3ClientStats, VpnError> {
        let mut idle_rounds = 0u32;
        while !stop.load(Ordering::Relaxed) {
            if self.pump_once_with_batch(tun, batch)? {
                idle_rounds = 0;
            } else {
                idle_rounds = idle_rounds.saturating_add(1);
                if idle_rounds <= 4 {
                    std::thread::yield_now();
                } else {
                    let wait_cap = Duration::from_millis(250).min(self.keepalive_interval);
                    if !tun.wait_readable(&self.socket, wait_cap) {
                        if idle_rounds <= 12 {
                            std::thread::sleep(Duration::from_micros(50).min(self.idle_sleep));
                        } else {
                            std::thread::sleep(self.idle_sleep);
                        }
                    }
                }
            }
        }
        Ok(self.stats.clone())
    }

    /// Pumps bidirectional L3 packets until `stop` becomes `true`, yielding briefly
    /// first and only sleeping when both TUN and UDP remain idle across multiple ticks.
    pub fn run(&mut self, tun: &mut dyn L3PacketIo, stop: &AtomicBool) -> Result<L3ClientStats, VpnError> {
        let mut single = StdUdpSingleDriver::new();
        self.run_with_batch(tun, &mut single, stop)
    }
}

/// Connects and runs the L3 UDP TUN client loop until `stop` becomes `true`.
pub fn run_l3_client_loop(
    cfg: L3ClientConfig,
    tun: &mut dyn L3PacketIo,
    stop: &AtomicBool,
) -> Result<L3ClientStats, VpnError> {
    let mut client = L3UdpClient::connect(cfg)?;
    client.run(tun, stop)
}

fn generate_ephemeral_secret() -> Result<[u8; 32], VpnError> {
    let mut out = [0u8; 32];
    csprng_fill(&mut out).map_err(|_| VpnError::HandshakeFailed)?;
    if out == [0u8; 32] {
        return Err(VpnError::HandshakeFailed);
    }
    Ok(out)
}

/// Linux OS TUN routing, DNS, and `nftables` kill-switch parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxTunNetConfig {
    pub tun_iface: String,
    pub tun_cidr: String,
    pub tun_ipv6_cidr: Option<String>,
    pub dns_ip: String,
    pub mtu: u16,
    pub vpn_endpoint_ip: String,
    pub vpn_port: u16,
    pub kill_switch_mode: KillSwitchMode,
}

impl LinuxTunNetConfig {
    pub fn from_session(
        tun_iface: &str,
        vpn_endpoint_ip: &str,
        vpn_port: u16,
        params: &L3SessionParams,
    ) -> Self {
        let ip = Ipv4Addr::from(params.assigned_ipv4);
        let ipv6 = format_ipv6(tun_ipv6_from_ipv4(params.assigned_ipv4));
        let dns = Ipv4Addr::from(params.dns_ipv4);
        Self {
            tun_iface: tun_iface.to_owned(),
            tun_cidr: format!("{ip}/24"),
            tun_ipv6_cidr: Some(format!("{ipv6}/64")),
            dns_ip: dns.to_string(),
            mtu: params.mtu,
            vpn_endpoint_ip: vpn_endpoint_ip.to_owned(),
            vpn_port,
            kill_switch_mode: KillSwitchMode::Off,
        }
    }
}

impl Default for LinuxTunNetConfig {
    fn default() -> Self {
        let dns = Ipv4Addr::from(DEFAULT_CLIENT_DNS_IPV4);
        let ipv6 = format_ipv6(tun_ipv6_from_ipv4([10, 66, 0, 2]));
        Self {
            tun_iface: DEFAULT_TUN_IFACE.to_owned(),
            tun_cidr: "10.66.0.2/24".to_owned(),
            tun_ipv6_cidr: Some(format!("{ipv6}/64")),
            dns_ip: dns.to_string(),
            mtu: DEFAULT_L3_MTU,
            vpn_endpoint_ip: String::new(),
            vpn_port: DEFAULT_L3_UDP_PORT,
            kill_switch_mode: KillSwitchMode::Off,
        }
    }
}

fn validate_linux_iface(iface: &str) -> Result<&str, VpnError> {
    let trimmed = iface.trim();
    if trimmed.is_empty() || trimmed.len() > 15 || trimmed == "lo" {
        return Err(VpnError::InvalidInput);
    }
    let bytes = trimmed.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphanumeric) {
        return Err(VpnError::InvalidInput);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(VpnError::InvalidInput);
    }
    Ok(trimmed)
}

fn validate_routably_pinned_ip(raw: &str) -> Result<IpAddr, VpnError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| !b.is_ascii() || b.is_ascii_whitespace())
    {
        return Err(VpnError::InvalidInput);
    }
    let ip: IpAddr = trimmed.parse().map_err(|_| VpnError::InvalidInput)?;
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(VpnError::InvalidInput);
    }
    Ok(ip)
}

fn validate_ipv4_cidr(cidr: &str) -> Result<String, VpnError> {
    let trimmed = cidr.trim();
    let (ip_str, prefix_str) = trimmed.split_once('/').ok_or(VpnError::InvalidInput)?;
    let ip: Ipv4Addr = ip_str.parse().map_err(|_| VpnError::InvalidInput)?;
    let prefix: u8 = prefix_str.parse().map_err(|_| VpnError::InvalidInput)?;
    if ip.is_unspecified() || ip.is_multicast() || prefix == 0 || prefix > 32 {
        return Err(VpnError::InvalidInput);
    }
    Ok(format!("{ip}/{prefix}"))
}

fn validate_ipv6_cidr(cidr: &str) -> Result<String, VpnError> {
    let trimmed = cidr.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(VpnError::InvalidInput);
    }
    let (ip_str, prefix_str) = trimmed.split_once('/').ok_or(VpnError::InvalidInput)?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VpnError::InvalidInput);
    }
    let ip: Ipv6Addr = ip_str.parse().map_err(|_| VpnError::InvalidInput)?;
    let prefix: u8 = prefix_str.parse().map_err(|_| VpnError::InvalidInput)?;
    if ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_loopback()
        || !(64..=128).contains(&prefix)
    {
        return Err(VpnError::InvalidInput);
    }
    Ok(format!("{ip}/{prefix}"))
}

fn nft_ip_match(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("ip daddr {v4}"),
        IpAddr::V6(v6) => format!("ip6 daddr {v6}"),
    }
}

/// Validates parameters and builds the mode-aware atomic `nft -f -` kill-switch
/// ruleset (`table inet blindvpn_ks`). Returns `Ok(None)` when `mode == KillSwitchMode::Off`.
/// Returns `Err(VpnError::InvalidInput)` on any malformed IP, port 0, or injection attempt.
pub fn try_build_nftables_killswitch_ruleset_with_mode(
    vpn_endpoint_ip: &str,
    vpn_port: u16,
    tun_iface: &str,
    dns_ip: &str,
    mode: KillSwitchMode,
) -> Result<Option<String>, VpnError> {
    if vpn_port == 0 {
        return Err(VpnError::InvalidInput);
    }
    let iface = validate_linux_iface(tun_iface)?;
    let endpoint = validate_routably_pinned_ip(vpn_endpoint_ip)?;
    let dns = validate_routably_pinned_ip(dns_ip)?;

    if mode == KillSwitchMode::Off {
        return Ok(None);
    }

    let ep_match = nft_ip_match(endpoint);
    let dns_match = nft_ip_match(dns);
    let mut rules = String::new();
    rules.push_str("add table inet blindvpn_ks\n");
    rules.push_str("flush table inet blindvpn_ks\n");
    rules.push_str("table inet blindvpn_ks {\n");
    rules.push_str("  chain output {\n");
    rules.push_str("    type filter hook output priority 0; policy drop;\n");
    rules.push_str("    oifname \"lo\" accept\n");
    rules.push_str(&format!("    oifname \"{iface}\" {dns_match} udp dport 53 accept\n"));
    rules.push_str(&format!("    oifname \"{iface}\" {dns_match} tcp dport 53 accept\n"));
    rules.push_str(&format!("    oifname \"{iface}\" accept\n"));
    if mode == KillSwitchMode::Standard {
        rules.push_str("    oifname \"tailscale0\" accept\n");
    }
    rules.push_str(&format!("    {ep_match} udp dport {vpn_port} accept\n"));
    rules.push_str(&format!("    {ep_match} tcp dport 443 accept\n"));
    rules.push_str("    udp sport 68 udp dport 67 accept\n");
    rules.push_str("    meta nfproto ipv6 udp sport 546 udp dport 547 accept\n");
    rules.push_str("    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n");
    rules.push_str("    udp dport { 53, 853 } reject with icmpx type admin-prohibited\n");
    rules.push_str("    tcp dport { 53, 853 } reject with icmpx type admin-prohibited\n");
    if mode == KillSwitchMode::Standard {
        rules.push_str("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/24 } accept\n");
        rules.push_str("    ip6 daddr { fe80::/10, fd7a:115c:a1e0::/48, ff02::/16 } accept\n");
    }
    rules.push_str("    reject with icmpx type admin-prohibited\n");
    rules.push_str("  }\n");
    rules.push_str("}\n");
    Ok(Some(rules))
}

/// Validates parameters and builds the atomic `nft -f -` `Standard` kill-switch
/// ruleset (`table inet blindvpn_ks`). Returns `Err(VpnError::InvalidInput)` on any
/// malformed IP, port 0, or non-interface injection attempt.
pub fn try_build_nftables_killswitch_ruleset(
    vpn_endpoint_ip: &str,
    vpn_port: u16,
    tun_iface: &str,
    dns_ip: &str,
) -> Result<String, VpnError> {
    try_build_nftables_killswitch_ruleset_with_mode(
        vpn_endpoint_ip,
        vpn_port,
        tun_iface,
        dns_ip,
        KillSwitchMode::Standard,
    )?
    .ok_or(VpnError::InvalidInput)
}

/// Pure function generating an atomic `nft -f -` table `inet blindvpn_ks`
/// `Standard` ruleset. Fails closed to an empty string on invalid/injected input.
pub fn build_nftables_killswitch_ruleset(
    vpn_endpoint_ip: &str,
    vpn_port: u16,
    tun_iface: &str,
    dns_ip: &str,
) -> String {
    try_build_nftables_killswitch_ruleset(vpn_endpoint_ip, vpn_port, tun_iface, dns_ip)
        .unwrap_or_default()
}

/// Parses `ip -4/-6 route get <endpoint>` stdout into `(via_gateway, dev_iface)`.
pub fn parse_ip_route_get(stdout: &str) -> (Option<String>, Option<String>) {
    let mut via = None;
    let mut dev = None;
    let tokens: Vec<&str> = stdout.split_whitespace().collect();
    let mut idx = 0usize;
    while idx + 1 < tokens.len() {
        match tokens[idx] {
            "via" if via.is_none() => {
                if let Ok(ip) = tokens[idx + 1].parse::<IpAddr>() {
                    via = Some(ip.to_string());
                }
                idx += 2;
            }
            "dev" if dev.is_none() => {
                let candidate = tokens[idx + 1];
                if candidate
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    && !candidate.is_empty()
                    && candidate.len() <= 15
                {
                    dev = Some(candidate.to_owned());
                }
                idx += 2;
            }
            _ => idx += 1,
        }
    }
    (via, dev)
}

/// Builds the exact deterministic `ip` command plan for configuring Linux TUN
/// interface (dual-stack IPv4 + IPv6), anti-loop endpoint host route, and
/// split-default tunnel routes.
pub fn build_linux_route_plan(
    cfg: &LinuxTunNetConfig,
    orig_via: Option<&str>,
    orig_dev: Option<&str>,
) -> Result<Vec<Vec<String>>, VpnError> {
    let iface = validate_linux_iface(&cfg.tun_iface)?;
    let cidr = validate_ipv4_cidr(&cfg.tun_cidr)?;
    let v6_cidr = cfg
        .tun_ipv6_cidr
        .as_deref()
        .map(validate_ipv6_cidr)
        .transpose()?;
    let endpoint = validate_routably_pinned_ip(&cfg.vpn_endpoint_ip)?;
    if cfg.mtu < 576 || cfg.mtu > 9000 || cfg.vpn_port == 0 {
        return Err(VpnError::InvalidInput);
    }
    let _ = validate_routably_pinned_ip(&cfg.dns_ip)?;

    let mut cmds = Vec::new();
    if let Some(dev) = orig_dev {
        let mut host_route = Vec::new();
        match endpoint {
            IpAddr::V4(ep_v4) => {
                host_route.extend(["route".to_owned(), "replace".to_owned(), format!("{ep_v4}/32")]);
                if let Some(via) = orig_via {
                    let _ = via.parse::<Ipv4Addr>().map_err(|_| VpnError::InvalidInput)?;
                    host_route.extend(["via".to_owned(), via.to_owned()]);
                }
            }
            IpAddr::V6(ep_v6) => {
                host_route.extend([
                    "-6".to_owned(),
                    "route".to_owned(),
                    "replace".to_owned(),
                    format!("{ep_v6}/128"),
                ]);
                if let Some(via) = orig_via {
                    let _ = via.parse::<Ipv6Addr>().map_err(|_| VpnError::InvalidInput)?;
                    host_route.extend(["via".to_owned(), via.to_owned()]);
                }
            }
        }
        host_route.extend(["dev".to_owned(), dev.to_owned()]);
        cmds.push(host_route);
    }

    cmds.push(vec![
        "addr".to_owned(),
        "replace".to_owned(),
        cidr,
        "dev".to_owned(),
        iface.to_owned(),
    ]);
    cmds.push(vec![
        "link".to_owned(),
        "set".to_owned(),
        "dev".to_owned(),
        iface.to_owned(),
        "mtu".to_owned(),
        cfg.mtu.to_string(),
        "txqueuelen".to_owned(),
        "2000".to_owned(),
        "up".to_owned(),
    ]);
    cmds.push(vec![
        "route".to_owned(),
        "replace".to_owned(),
        "0.0.0.0/1".to_owned(),
        "dev".to_owned(),
        iface.to_owned(),
    ]);
    cmds.push(vec![
        "route".to_owned(),
        "replace".to_owned(),
        "128.0.0.0/1".to_owned(),
        "dev".to_owned(),
        iface.to_owned(),
    ]);
    if let Some(v6) = v6_cidr {
        cmds.push(vec![
            "-6".to_owned(),
            "addr".to_owned(),
            "replace".to_owned(),
            v6,
            "dev".to_owned(),
            iface.to_owned(),
        ]);
        cmds.push(vec![
            "-6".to_owned(),
            "route".to_owned(),
            "replace".to_owned(),
            "::/1".to_owned(),
            "dev".to_owned(),
            iface.to_owned(),
        ]);
        cmds.push(vec![
            "-6".to_owned(),
            "route".to_owned(),
            "replace".to_owned(),
            "8000::/1".to_owned(),
            "dev".to_owned(),
            iface.to_owned(),
        ]);
    }
    Ok(cmds)
}

/// RAII guard holding Linux TUN routes, DNS state, and `nftables` kill-switch.
/// Dropping the guard automatically executes `teardown_linux_tun_routes` so
/// disconnecting or unwinding on error never leaves the host offline.
pub struct LinuxTunRouteGuard {
    config: LinuxTunNetConfig,
    endpoint_host_route: Option<String>,
    saved_resolv_conf: Option<Vec<u8>>,
    used_resolvectl: bool,
    nft_table_installed: bool,
    routes_applied: bool,
    ipv6_routes_installed: bool,
    active: bool,
}

impl LinuxTunRouteGuard {
    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn config(&self) -> &LinuxTunNetConfig {
        &self.config
    }

    pub fn nft_table_installed(&self) -> bool {
        self.nft_table_installed
    }

    pub fn ipv6_routes_installed(&self) -> bool {
        self.ipv6_routes_installed
    }
}

impl Drop for LinuxTunRouteGuard {
    fn drop(&mut self) {
        let _ = teardown_linux_tun_routes(self);
    }
}

fn find_tool(candidates: &[&'static str]) -> Option<&'static str> {
    for &path in candidates {
        if Path::new(path).exists() {
            return Some(path);
        }
    }
    None
}

fn run_ip(args: &[String]) -> Result<(), VpnError> {
    let ip_bin = find_tool(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]).unwrap_or("ip");
    let out = Command::new(ip_bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| VpnError::IoError(format!("ip exec failed: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(VpnError::IoError(format!(
            "ip {} failed: {}",
            args.join(" "),
            err.trim()
        )));
    }
    Ok(())
}

fn run_nft_stdin(ruleset: &str) -> Result<(), VpnError> {
    let nft_bin = find_tool(&["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]).unwrap_or("nft");
    let mut child = Command::new(nft_bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| VpnError::IoError(format!("nft exec failed: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(ruleset.as_bytes())
            .map_err(|e| VpnError::IoError(format!("nft stdin write failed: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| VpnError::IoError(format!("nft wait failed: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(VpnError::IoError(format!("nft -f - failed: {}", err.trim())));
    }
    Ok(())
}

fn discover_endpoint_uplink(endpoint_ip: IpAddr) -> (Option<String>, Option<String>) {
    let ip_bin = find_tool(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]).unwrap_or("ip");
    let flag = match endpoint_ip {
        IpAddr::V4(_) => "-4",
        IpAddr::V6(_) => "-6",
    };
    let Ok(out) = Command::new(ip_bin)
        .args([flag, "route", "get", &endpoint_ip.to_string()])
        .stdin(Stdio::null())
        .output()
    else {
        return (None, None);
    };
    if !out.status.success() {
        return (None, None);
    }
    parse_ip_route_get(&String::from_utf8_lossy(&out.stdout))
}

fn resolv_conf_uses_systemd_stub() -> bool {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return false;
    };
    text.lines().any(|line| {
        let t = line.trim();
        !t.starts_with('#') && t.contains("127.0.0.53")
    })
}

fn configure_linux_dns(
    iface: &str,
    dns_ip: &str,
    guard: &mut LinuxTunRouteGuard,
) -> Result<(), VpnError> {
    if resolv_conf_uses_systemd_stub() {
        if let Some(res_bin) = find_tool(&["/usr/bin/resolvectl", "/bin/resolvectl"]) {
            let ok_dns = Command::new(res_bin)
                .args(["dns", iface, dns_ip])
                .stdin(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            let ok_dom = ok_dns
                && Command::new(res_bin)
                    .args(["domain", iface, "~."])
                    .stdin(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
            let ok_def = ok_dom
                && Command::new(res_bin)
                    .args(["default-route", iface, "yes"])
                    .stdin(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
            if ok_def {
                let _ = Command::new(res_bin)
                    .args(["dnssec", iface, "no"])
                    .stdin(Stdio::null())
                    .status();
                let _ = Command::new(res_bin)
                    .args(["dnsovertls", iface, "no"])
                    .stdin(Stdio::null())
                    .status();
                let _ = Command::new(res_bin)
                    .arg("flush-caches")
                    .stdin(Stdio::null())
                    .status();
                guard.used_resolvectl = true;
                return Ok(());
            }
        }
    }

    let resolv_path = Path::new("/etc/resolv.conf");
    if let Ok(prev) = std::fs::read(resolv_path) {
        guard.saved_resolv_conf = Some(prev);
    }
    let body = format!("# Managed by BlindVPN ({iface})\nnameserver {dns_ip}\n");
    std::fs::write(resolv_path, body.as_bytes())
        .map_err(|e| VpnError::IoError(format!("write /etc/resolv.conf failed: {e}")))?;
    Ok(())
}

fn enable_linux_iface_ipv6_best_effort(iface: &str) {
    let sysctl_bin =
        find_tool(&["/usr/sbin/sysctl", "/sbin/sysctl", "/usr/bin/sysctl"]).unwrap_or("sysctl");
    let key = format!("net.ipv6.conf.{iface}.disable_ipv6=0");
    let _ = Command::new(sysctl_bin)
        .args(["-w", &key])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{iface}/disable_ipv6"), b"0\n");
}

/// Atomically applies Linux TUN interface dual-stack address/MTU, endpoint bypass host
/// route, default tunnel routes, DNS routing, and optional `nftables` kill-switch.
/// Rolls back cleanly on any failure and returns an RAII `LinuxTunRouteGuard`.
pub fn apply_linux_tun_routes(cfg: &LinuxTunNetConfig) -> Result<LinuxTunRouteGuard, VpnError> {
    let iface = validate_linux_iface(&cfg.tun_iface)?.to_owned();
    let _ = validate_ipv4_cidr(&cfg.tun_cidr)?;
    let _ = cfg
        .tun_ipv6_cidr
        .as_deref()
        .map(validate_ipv6_cidr)
        .transpose()?;
    let endpoint = validate_routably_pinned_ip(&cfg.vpn_endpoint_ip)?;
    let dns = validate_routably_pinned_ip(&cfg.dns_ip)?;
    let ruleset_opt = try_build_nftables_killswitch_ruleset_with_mode(
        &cfg.vpn_endpoint_ip,
        cfg.vpn_port,
        &iface,
        &cfg.dns_ip,
        cfg.kill_switch_mode,
    )?;

    let (orig_via, orig_dev) = discover_endpoint_uplink(endpoint);
    let plan = build_linux_route_plan(cfg, orig_via.as_deref(), orig_dev.as_deref())?;

    let mut guard = LinuxTunRouteGuard {
        config: cfg.clone(),
        endpoint_host_route: if orig_dev.is_some() {
            match endpoint {
                IpAddr::V4(ep_v4) => Some(format!("{ep_v4}/32")),
                IpAddr::V6(ep_v6) => Some(format!("{ep_v6}/128")),
            }
        } else {
            None
        },
        saved_resolv_conf: None,
        used_resolvectl: false,
        nft_table_installed: false,
        routes_applied: false,
        ipv6_routes_installed: false,
        active: true,
    };

    if cfg.tun_ipv6_cidr.is_some() {
        enable_linux_iface_ipv6_best_effort(&iface);
    }

    for args in &plan {
        if args.first().map(String::as_str) == Some("-6") {
            guard.ipv6_routes_installed = true;
        } else {
            guard.routes_applied = true;
        }
        if let Err(err) = run_ip(args) {
            let _ = teardown_linux_tun_routes(&mut guard);
            return Err(err);
        }
    }

    if let Err(err) = configure_linux_dns(&iface, &dns.to_string(), &mut guard) {
        let _ = teardown_linux_tun_routes(&mut guard);
        return Err(err);
    }

    if let Some(ref ruleset) = ruleset_opt {
        if let Err(err) = run_nft_stdin(ruleset) {
            let _ = teardown_linux_tun_routes(&mut guard);
            return Err(err);
        }
        guard.nft_table_installed = true;
    }

    Ok(guard)
}

/// Idempotently removes the `nftables` kill-switch table (if installed), tunnel
/// dual-stack default routes, endpoint host route, and restores prior DNS settings.
pub fn teardown_linux_tun_routes(guard: &mut LinuxTunRouteGuard) -> Result<(), VpnError> {
    if !guard.active {
        return Ok(());
    }
    guard.active = false;

    let mut first_err: Option<VpnError> = None;

    if guard.nft_table_installed {
        if let Err(e) = run_nft_stdin("table inet blindvpn_ks\ndelete table inet blindvpn_ks\n") {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        guard.nft_table_installed = false;
    }

    if guard.used_resolvectl {
        if let Some(res_bin) = find_tool(&["/usr/bin/resolvectl", "/bin/resolvectl"]) {
            let _ = Command::new(res_bin)
                .args(["revert", &guard.config.tun_iface])
                .stdin(Stdio::null())
                .status();
            let _ = Command::new(res_bin)
                .arg("flush-caches")
                .stdin(Stdio::null())
                .status();
        }
        guard.used_resolvectl = false;
    }

    if let Some(prev) = guard.saved_resolv_conf.take() {
        if let Err(e) = std::fs::write("/etc/resolv.conf", prev) {
            if first_err.is_none() {
                first_err = Some(VpnError::IoError(format!(
                    "restore /etc/resolv.conf failed: {e}"
                )));
            }
        }
    }

    let iface = &guard.config.tun_iface;
    if guard.ipv6_routes_installed {
        for target in ["::/1", "8000::/1"] {
            let _ = run_ip(&[
                "-6".to_owned(),
                "route".to_owned(),
                "del".to_owned(),
                target.to_owned(),
                "dev".to_owned(),
                iface.clone(),
            ]);
        }
        if let Some(ref raw_v6) = guard.config.tun_ipv6_cidr {
            if let Ok(v6_cidr) = validate_ipv6_cidr(raw_v6) {
                let _ = run_ip(&[
                    "-6".to_owned(),
                    "addr".to_owned(),
                    "del".to_owned(),
                    v6_cidr,
                    "dev".to_owned(),
                    iface.clone(),
                ]);
            }
        }
        guard.ipv6_routes_installed = false;
    }

    if guard.routes_applied {
        for target in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = run_ip(&[
                "route".to_owned(),
                "del".to_owned(),
                target.to_owned(),
                "dev".to_owned(),
                iface.clone(),
            ]);
        }
        if let Some(ref host_cidr) = guard.endpoint_host_route {
            if host_cidr.contains(':') {
                let _ = run_ip(&[
                    "-6".to_owned(),
                    "route".to_owned(),
                    "del".to_owned(),
                    host_cidr.clone(),
                ]);
            } else {
                let _ = run_ip(&[
                    "route".to_owned(),
                    "del".to_owned(),
                    host_cidr.clone(),
                ]);
            }
        }
        let _ = run_ip(&[
            "link".to_owned(),
            "set".to_owned(),
            "dev".to_owned(),
            iface.clone(),
            "down".to_owned(),
        ]);
        guard.routes_applied = false;
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Readiness sentinel emitted by `blindvpn l3-connect --pass-stdin` once the
/// kernel TUN device, routes, DNS lock, and OS kill-switch are live.
pub const L3_READY_SENTINEL: &str = "BLINDVPN_L3_READY ";

/// Parses the active TUN interface name from a `BLINDVPN_L3_READY ...` line.
pub fn parse_ready_sentinel_iface(line: &str) -> Option<String> {
    let rest = line.trim().strip_prefix(L3_READY_SENTINEL)?;
    for tok in rest.split_whitespace() {
        if let Some(iface) = tok.strip_prefix("iface=") {
            let valid = !iface.is_empty()
                && iface.len() <= 32
                && !iface.starts_with('-')
                && iface
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if valid {
                return Some(iface.to_owned());
            }
            return None;
        }
    }
    None
}

/// Managed child process running `blindvpn l3-connect --pass-stdin --iface <iface>`
/// for default-on, zero-flag device-wide TUN + kill-switch from the desktop UI.
///
/// Keeping `stdin` open binds the child's lifetime to this handle: dropping or
/// stopping the handle (or even a crash/SIGKILL of the desktop UI) closes the
/// pipe -> child observes EOF -> OS route/firewall guard atomically restores
/// routes, DNS overrides, and firewall rules.
pub struct L3TunProcessHandle {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    iface: String,
    active: bool,
    last_exit_detail: Option<String>,
}

impl L3TunProcessHandle {
    /// Wraps an already-spawned child process and optional `stdin` lifetime pipe.
    pub fn from_child(
        child: std::process::Child,
        stdin: Option<std::process::ChildStdin>,
        iface: String,
    ) -> Self {
        Self {
            child,
            stdin,
            iface,
            active: true,
            last_exit_detail: None,
        }
    }

    /// Returns `true` while the helper's lifetime `stdin` pipe is still held open.
    pub fn has_stdin(&self) -> bool {
        self.stdin.is_some()
    }

    /// Returns the active kernel TUN interface name (e.g. `"bvpn0"`, `"utun4"`, `"BlindVPN"`).
    pub fn iface(&self) -> &str {
        &self.iface
    }

    /// Returns `true` when the privileged L3 TUN helper reported `L3_READY_SENTINEL`.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Non-blocking liveness poll: reaps an exited helper child immediately via
    /// `try_wait()` and closes its `stdin` pipe so `[sudo] <defunct>` never leaks.
    pub fn poll_alive(&mut self) -> bool {
        if !self.active {
            return false;
        }
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(status)) => {
                self.active = false;
                drop(self.stdin.take());
                self.last_exit_detail = Some(format!("L3 TUN helper exited ({status})"));
                false
            }
            Err(err) => {
                self.active = false;
                drop(self.stdin.take());
                self.last_exit_detail = Some(format!("L3 TUN helper wait failed: {err}"));
                false
            }
        }
    }

    /// Polls liveness and returns a human-readable exit detail if the helper
    /// has already exited.
    pub fn poll_exit_detail(&mut self) -> Option<String> {
        if self.poll_alive() {
            return None;
        }
        self.last_exit_detail.clone()
    }

    /// Attempts to start the device-wide L3 TUN helper on Linux, macOS, or Windows
    /// with an explicit `KillSwitchMode`, without blocking on interactive prompts:
    /// - `KillSwitchMode::Off`: `l3-connect --pass-stdin --iface <iface>` (zero firewall rules).
    /// - `KillSwitchMode::Standard`: appends `--kill-switch standard`.
    /// - `KillSwitchMode::StrictLockdown`: appends `--kill-switch strict`.
    /// Fails closed on invalid `bp1_` pass format or unavailable privilege/TUN helper.
    pub fn spawn_for_pass_with_mode(
        pass_code: &str,
        mode: KillSwitchMode,
    ) -> Result<Self, VpnError> {
        Self::spawn_for_pass_with_endpoint(pass_code, mode, None)
    }

    pub fn spawn_for_pass_with_endpoint(
        pass_code: &str,
        mode: KillSwitchMode,
        udp_endpoint: Option<&str>,
    ) -> Result<Self, VpnError> {
        let pass_trimmed = pass_code.trim();
        if !pass_trimmed.starts_with("bp1_") {
            return Err(VpnError::InvalidInput);
        }
        if std::env::var("BLINDVPN_DISABLE_AUTO_TUN").ok().as_deref() == Some("1") {
            return Err(VpnError::IoError("L3 TUN auto-spawn disabled".to_owned()));
        }
        let stdin_payload = match udp_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ep) => format!("{pass_trimmed} {ep}"),
            None => pass_trimmed.to_owned(),
        };
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            let (cmd, default_iface) = build_default_l3_command(mode)
                .ok_or_else(|| VpnError::IoError("L3 TUN helper unavailable".to_owned()))?;
            spawn_l3_child_and_wait_ready(cmd, &stdin_payload, default_iface)
                .ok_or_else(|| VpnError::IoError("L3 TUN helper failed to start".to_owned()))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = (mode, stdin_payload);
            Err(VpnError::IoError("L3 TUN unsupported on this platform".to_owned()))
        }
    }

    /// Attempts to start the device-wide L3 TUN helper with default `KillSwitchMode::Off`.
    pub fn spawn_for_pass(pass_code: &str) -> Result<Self, VpnError> {
        Self::spawn_for_pass_with_mode(pass_code, KillSwitchMode::Off)
    }

    /// Non-throwing wrapper around `spawn_for_pass_with_mode`.
    pub fn try_spawn_with_mode(pass: &str, mode: KillSwitchMode) -> Option<Self> {
        Self::spawn_for_pass_with_mode(pass, mode).ok()
    }

    /// Non-throwing wrapper around `spawn_for_pass_with_endpoint`.
    pub fn try_spawn_with_mode_and_endpoint(
        pass: &str,
        mode: KillSwitchMode,
        udp_endpoint: Option<&str>,
    ) -> Option<Self> {
        Self::spawn_for_pass_with_endpoint(pass, mode, udp_endpoint).ok()
    }

    /// Non-throwing wrapper around `spawn_for_pass` (default `KillSwitchMode::Off`).
    pub fn try_spawn_default(pass: &str) -> Option<Self> {
        Self::try_spawn_with_mode(pass, KillSwitchMode::Off)
    }

    /// Cleanly stops the L3 TUN child by closing `stdin` (triggering EOF teardown
    /// of firewall kill-switch, routes, and DNS) and reaping the child process.
    pub fn stop(&mut self) {
        self.active = false;
        drop(self.stdin.take());
        let _ = wait_child_exit(&mut self.child, Duration::from_secs(2));
    }
}

impl Drop for L3TunProcessHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Builds the exact fixed `blindvpn` CLI argument list for `l3-connect` under `mode`.
/// In `KillSwitchMode::Off`, omits `--kill-switch` so zero-flag sudoers rules match.
pub fn build_l3_connect_args(iface: &str, mode: KillSwitchMode) -> Vec<String> {
    let mut args = vec![
        "l3-connect".to_owned(),
        "--pass-stdin".to_owned(),
        "--iface".to_owned(),
        iface.to_owned(),
    ];
    match mode {
        KillSwitchMode::Off => {}
        KillSwitchMode::Standard | KillSwitchMode::StrictLockdown => {
            args.push("--kill-switch".to_owned());
            args.push(mode.as_str().to_owned());
        }
    }
    args
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn build_unix_l3_command(iface: &str, is_root: bool, mode: KillSwitchMode) -> Option<Command> {
    let l3_args = build_l3_connect_args(iface, mode);
    if is_root {
        let exe = std::env::current_exe().ok()?;
        let mut c = Command::new(exe);
        c.args(&l3_args);
        return Some(c);
    }
    let sys_bin = Path::new("/usr/local/bin/blindvpn");
    if !sys_bin.exists() {
        return None;
    }
    let sudo_bin = find_tool(&["/usr/bin/sudo", "/bin/sudo"])?;
    let mut c = Command::new(sudo_bin);
    c.args(["-n", "/usr/local/bin/blindvpn"]);
    c.args(&l3_args);
    Some(c)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn build_default_l3_command(mode: KillSwitchMode) -> Option<(Command, String)> {
    #[cfg(target_os = "linux")]
    {
        let iface = DEFAULT_TUN_IFACE.to_owned();
        let cmd = build_unix_l3_command(&iface, linux_effective_uid_is_zero(), mode)?;
        return Some((cmd, iface));
    }
    #[cfg(target_os = "macos")]
    {
        let iface = "utun".to_owned();
        let cmd = build_unix_l3_command(&iface, macos_effective_uid_is_zero(), mode)?;
        return Some((cmd, iface));
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let iface = "BlindVPN".to_owned();
        let exe = std::env::current_exe().ok()?;
        let wintun_dll = exe.parent()?.join("wintun.dll");
        if !wintun_dll.is_file() {
            return None;
        }
        let mut cmd = Command::new(&exe);
        cmd.args(build_l3_connect_args(&iface, mode));
        cmd.creation_flags(CREATE_NO_WINDOW);
        Some((cmd, iface))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn spawn_l3_child_and_wait_ready(
    mut cmd: Command,
    pass: &str,
    default_iface: String,
) -> Option<L3TunProcessHandle> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    if stdin
        .write_all(format!("{}\n", pass.trim()).as_bytes())
        .is_err()
        || stdin.flush().is_err()
    {
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let stdout = child.stdout.take()?;
    let fallback_iface = default_iface.clone();
    let (tx, rx) = std::sync::mpsc::channel::<Option<String>>();
    let _ = std::thread::spawn(move || {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        let mut ready_iface = None;
        for _ in 0..8 {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if let Some(parsed) = parse_ready_sentinel_iface(&line) {
                        ready_iface = Some(parsed);
                        break;
                    }
                    if line.starts_with(L3_READY_SENTINEL) {
                        ready_iface = Some(fallback_iface);
                        break;
                    }
                }
            }
        }
        let _ = tx.send(ready_iface);
    });
    let ready_iface = rx.recv_timeout(Duration::from_secs(7)).ok().flatten();
    let Some(iface) = ready_iface else {
        drop(stdin);
        let _ = wait_child_exit(&mut child, Duration::from_millis(800));
        return None;
    };
    Some(L3TunProcessHandle::from_child(child, Some(stdin), iface))
}

#[cfg(target_os = "macos")]
fn macos_effective_uid_is_zero() -> bool {
    let Ok(out) = Command::new("/usr/bin/id")
        .arg("-u")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "0"
}

#[cfg(target_os = "linux")]
fn linux_effective_uid_is_zero() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(eff) = rest.split_whitespace().nth(1) {
                return eff == "0";
            }
        }
    }
    false
}

fn wait_child_exit(child: &mut std::process::Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return false,
        }
    }
}

/// Windows WinINET `ProxyOverride` list keeping local loopback traffic direct.
pub const WINDOWS_PROXY_BYPASS: &str = "localhost;127.0.0.1;*.localhost;<local>";

/// macOS `networksetup -setproxybypassdomains` list keeping local loopback traffic direct.
pub const MACOS_PROXY_BYPASS: &[&str] = &["localhost", "127.0.0.1", "*.localhost"];

static WININET_REFRESH_HOOK: OnceLock<fn()> = OnceLock::new();

/// Registers an optional safe callback invoked after Windows registry proxy
/// updates so binary callers can notify WinINET (`InternetSetOptionW`) while
/// keeping `src/lib.rs` 100% `#![forbid(unsafe_code)]`.
pub fn set_wininet_refresh_hook(f: fn()) {
    let _ = WININET_REFRESH_HOOK.set(f);
}

#[cfg(target_os = "windows")]
const WINDOWS_INET_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[cfg(target_os = "windows")]
fn trigger_wininet_refresh_hook() {
    if let Some(f) = WININET_REFRESH_HOOK.get() {
        f();
    }
}

#[cfg(target_os = "windows")]
fn disable_windows_proxy_registry() {
    let _ = Command::new("reg.exe")
        .args([
            "add",
            WINDOWS_INET_KEY,
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            "0",
            "/f",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    trigger_wininet_refresh_hook();
}

fn is_blindvpn_socks_value(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    let Some(port_str) = lower.strip_prefix("socks=127.0.0.1:") else {
        return false;
    };
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Returns `true` only when Windows `reg.exe query ... /v ProxyServer` output
/// matches a BlindVPN-owned loopback SOCKS5 setting (`socks=127.0.0.1:<port>`).
pub fn is_blindvpn_windows_proxy_reg(reg_stdout: &str) -> bool {
    for line in reg_stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() == 1 && is_blindvpn_socks_value(tokens[0]) {
            return true;
        }
        if tokens.len() == 3
            && tokens[0].eq_ignore_ascii_case("ProxyServer")
            && tokens[1].starts_with("REG_")
            && is_blindvpn_socks_value(tokens[2])
        {
            return true;
        }
    }
    false
}

/// Returns `true` only when macOS `networksetup -getsocksfirewallproxy <svc>`
/// reports both `Enabled: Yes` and `Server: 127.0.0.1`.
pub fn is_blindvpn_macos_proxy_status(stdout: &str) -> bool {
    let mut enabled = false;
    let mut loopback_server = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Enabled:") {
            enabled = val.trim().eq_ignore_ascii_case("Yes");
        } else if let Some(val) = trimmed.strip_prefix("Server:") {
            loopback_server = val.trim() == "127.0.0.1";
        }
    }
    enabled && loopback_server
}

#[cfg(target_os = "macos")]
fn list_macos_network_services() -> Vec<String> {
    let Ok(out) = Command::new("/usr/sbin/networksetup")
        .arg("-listallnetworkservices")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|svc| !svc.is_empty() && !svc.starts_with('*'))
        .map(str::to_owned)
        .collect()
}

/// Crash-safe startup recovery: clears a stale BlindVPN loopback SOCKS5 proxy
/// left behind by a prior crash without ever touching a user's corporate proxy.
pub fn clear_stale_system_proxy() {
    if std::env::var("BLINDVPN_DISABLE_SYSTEM_PROXY").ok().as_deref() == Some("1") {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("reg.exe")
            .args(["query", WINDOWS_INET_KEY, "/v", "ProxyServer"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success()
                && is_blindvpn_windows_proxy_reg(&String::from_utf8_lossy(&out.stdout))
            {
                disable_windows_proxy_registry();
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        for svc in list_macos_network_services() {
            if let Ok(out) = Command::new("/usr/sbin/networksetup")
                .args(["-getsocksfirewallproxy", &svc])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            {
                if out.status.success()
                    && is_blindvpn_macos_proxy_status(&String::from_utf8_lossy(&out.stdout))
                {
                    let _ = Command::new("/usr/sbin/networksetup")
                        .args(["-setsocksfirewallproxystate", &svc, "off"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
        }
    }
}

/// RAII OS-level system SOCKS5 proxy guard for Windows and macOS so clicking
/// Connect routes desktop browsers and apps automatically with zero manual
/// proxy setup, and cleanly restores prior OS proxy settings on Disconnect/Drop.
/// On Linux this is a no-op because kernel `/dev/net/tun` + `nftables` is used.
pub struct SystemProxyGuard {
    active: bool,
    #[cfg(target_os = "macos")]
    services: Vec<String>,
}

impl SystemProxyGuard {
    /// Returns `true` when OS system SOCKS5 proxy was enabled by this guard.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Enables OS system SOCKS5 proxy pointing at `socks_addr` (`127.0.0.1:<port>`)
    /// on Windows and macOS with localhost bypass domains. Returns `None` on
    /// Linux or when disabled for tests.
    pub fn enable(socks_addr: &str) -> Option<Self> {
        if std::env::var("BLINDVPN_DISABLE_SYSTEM_PROXY").ok().as_deref() == Some("1") {
            return None;
        }
        let sa: SocketAddr = socks_addr.parse().ok()?;
        if !sa.ip().is_loopback() || sa.port() == 0 {
            return None;
        }
        #[cfg(target_os = "windows")]
        {
            let proxy_val = format!("socks={}:{}", sa.ip(), sa.port());
            let ok1 = Command::new("reg.exe")
                .args([
                    "add",
                    WINDOWS_INET_KEY,
                    "/v",
                    "ProxyServer",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &proxy_val,
                    "/f",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            let ok_override = ok1
                && Command::new("reg.exe")
                    .args([
                        "add",
                        WINDOWS_INET_KEY,
                        "/v",
                        "ProxyOverride",
                        "/t",
                        "REG_SZ",
                        "/d",
                        WINDOWS_PROXY_BYPASS,
                        "/f",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
            if ok1 && ok_override {
                let ok2 = Command::new("reg.exe")
                    .args([
                        "add",
                        WINDOWS_INET_KEY,
                        "/v",
                        "ProxyEnable",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        "1",
                        "/f",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                if ok2 {
                    trigger_wininet_refresh_hook();
                    return Some(Self { active: true });
                }
            }
            return None;
        }
        #[cfg(target_os = "macos")]
        {
            let host = sa.ip().to_string();
            let port = sa.port().to_string();
            let mut applied = Vec::new();
            for svc in list_macos_network_services() {
                let ok1 = Command::new("/usr/sbin/networksetup")
                    .args(["-setsocksfirewallproxy", &svc, &host, &port])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                let ok_bypass = ok1
                    && Command::new("/usr/sbin/networksetup")
                        .arg("-setproxybypassdomains")
                        .arg(&svc)
                        .args(MACOS_PROXY_BYPASS)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success());
                if ok1 && ok_bypass {
                    let ok2 = Command::new("/usr/sbin/networksetup")
                        .args(["-setsocksfirewallproxystate", &svc, "on"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success());
                    if ok2 {
                        applied.push(svc);
                    }
                }
            }
            if applied.is_empty() {
                return None;
            }
            return Some(Self {
                active: true,
                services: applied,
            });
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = sa;
            None
        }
    }

    /// Reverts the OS system SOCKS5 proxy back to disabled.
    pub fn disable(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        #[cfg(target_os = "windows")]
        {
            disable_windows_proxy_registry();
        }
        #[cfg(target_os = "macos")]
        {
            for svc in self.services.drain(..) {
                let _ = Command::new("/usr/sbin/networksetup")
                    .args(["-setsocksfirewallproxystate", &svc, "off"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        self.disable();
    }
}
