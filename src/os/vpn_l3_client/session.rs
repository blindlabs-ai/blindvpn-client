use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use crate::udp_batch::csprng_fill;
use crate::boundary_fsm::{
    classify_std_io_error, BoundaryEvent, BoundarySnapshot, IoFaultClass, L3BoundaryFsm,
};
use crate::handshake::HandshakeInitiator;
use crate::l3_downlink_qos::L3FlowFairPacer;
use crate::l3_erasure_fec::L3ErasureFecReceiver;
use crate::vpn_l3_proto::{
    decode_handshake_resp, encode_handshake_init, encode_keepalive_frame, ip_packet_version,
    open_l3_wire_packet_into, L3PacketIo, L3SessionParams, HANDSHAKE_RESP_WIRE_LEN,
    MAX_L3_PACKET_LEN,
};
use crate::udp_batch::{L3UdpBatchDriver, StdUdpSingleDriver};
use crate::wire_packet::{
    seal_wire_packet_into, ReplayWindow1024, FLAG_FEC_SHARD, MSG_DATA, MSG_KEEPALIVE,
};
use crate::VpnError;

use super::consts::{
    CLIENT_UPLINK_CODEL_INTERVAL_US, CLIENT_UPLINK_CODEL_TARGET_US,
    CLIENT_UPLINK_MAX_QUEUED_BYTES, DEFAULT_KEEPALIVE_INTERVAL, MAX_TUN_DRAIN_PER_TICK,
    MAX_UDP_DRAIN_PER_TICK, ROAM_REBIND_COOLDOWN, ROAM_RX_SILENCE_THRESHOLD,
    SLEEP_WAKE_WALL_JUMP_THRESHOLD, WIRE_OVERHEAD_RESERVE,
};
use super::types::{L3ClientConfig, L3ClientStats, L3UdpClient};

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
            rx_gro_buf: Vec::with_capacity(64 * MAX_L3_PACKET_LEN),
            rx_gro_ranges: Vec::with_capacity(64),
            uplink_pacer: L3FlowFairPacer::with_config(
                CLIENT_UPLINK_MAX_QUEUED_BYTES,
                CLIENT_UPLINK_CODEL_TARGET_US,
                CLIENT_UPLINK_CODEL_INTERVAL_US,
            ),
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

    fn send_keepalive_inner(&mut self, allow_roam: bool) -> Result<(), VpnError> {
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
                if allow_roam {
                    let _ = self.try_roam_if_allowed();
                } else {
                    let _ = self.boundary_fsm.on_transient_io();
                }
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

    fn send_keepalive_no_roam(&mut self) -> Result<(), VpnError> {
        self.send_keepalive_inner(false)
    }

    pub fn send_keepalive(&mut self) -> Result<(), VpnError> {
        self.send_keepalive_inner(true)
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
                    self.rx_gro_buf.clear();
                    self.rx_gro_ranges.clear();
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
                                            let start = self.rx_gro_buf.len();
                                            self.rx_gro_buf.extend_from_slice(&self.rx_scratch);
                                            self.rx_gro_ranges.push((start, self.rx_gro_buf.len()));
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
                    if !self.rx_gro_ranges.is_empty() {
                        let expected = self.rx_gro_ranges.len();
                        match tun.write_packets_batch(&self.rx_gro_buf, &self.rx_gro_ranges) {
                            Ok(wrote) => {
                                self.boundary_fsm.record_io_ok();
                                self.stats.tun_packets_rx =
                                    self.stats.tun_packets_rx.saturating_add(wrote as u64);
                                self.stats.tun_write_drops = self
                                    .stats
                                    .tun_write_drops
                                    .saturating_add(expected.saturating_sub(wrote) as u64);
                            }
                            Err(e)
                                if classify_std_io_error(&e)
                                    == IoFaultClass::TransientBackpressure =>
                            {
                                self.stats.tun_write_drops =
                                    self.stats.tun_write_drops.saturating_add(expected as u64);
                                brake_tripped |= self.boundary_fsm.on_transient_io().brake_tripped;
                            }
                            Err(e) => {
                                self.boundary_fsm.step(BoundaryEvent::FatalIoFault);
                                return Err(VpnError::IoError(e.to_string()));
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
        const UPLINK_MICRO_BATCH: usize = 64;
        let mut tun_total = 0usize;
        let mut direct_mode = self.uplink_pacer.is_empty();
        while tun_total < MAX_TUN_DRAIN_PER_TICK {
            let mut batch_sent = 0usize;
            let mut batch_enq = 0usize;
            let mut brake_tripped = false;
            if direct_mode {
                while batch_sent < UPLINK_MICRO_BATCH && tun_total < MAX_TUN_DRAIN_PER_TICK {
                    match tun.read_packet(&mut tun_buf) {
                        Ok(n) if n > 0 => {
                            let pkt = &tun_buf[..n];
                            if ip_packet_version(pkt).is_none() {
                                self.stats.bad_frames = self.stats.bad_frames.saturating_add(1);
                                continue;
                            }
                            tun_total += 1;
                            let (tripped, dropped) = self.stage_uplink_pkt(pkt, batch)?;
                            if dropped {
                                direct_mode = false;
                            }
                            progressed = true;
                            batch_sent += 1;
                            if tripped {
                                brake_tripped = true;
                                break;
                            }
                        }
                        Ok(_) => break,
                        Err(e)
                            if classify_std_io_error(&e) == IoFaultClass::TransientBackpressure =>
                        {
                            break;
                        }
                        Err(e) => {
                            self.boundary_fsm.step(BoundaryEvent::FatalIoFault);
                            return Err(VpnError::IoError(e.to_string()));
                        }
                    }
                }
            } else {
                while batch_enq < UPLINK_MICRO_BATCH && tun_total < MAX_TUN_DRAIN_PER_TICK {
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
                        Err(e)
                            if classify_std_io_error(&e) == IoFaultClass::TransientBackpressure =>
                        {
                            break;
                        }
                        Err(e) => {
                            self.boundary_fsm.step(BoundaryEvent::FatalIoFault);
                            return Err(VpnError::IoError(e.to_string()));
                        }
                    }
                }
                let deq_us = self.epoch.elapsed().as_micros() as u64;
                while batch_sent < UPLINK_MICRO_BATCH {
                    if self
                        .uplink_pacer
                        .dequeue_into(deq_us, &mut self.qos_scratch)
                        .is_none()
                    {
                        break;
                    }
                    let pkt_len = self.qos_scratch.len();
                    tun_buf[..pkt_len].copy_from_slice(&self.qos_scratch[..pkt_len]);
                    let (tripped, _) = self.stage_uplink_pkt(&tun_buf[..pkt_len], batch)?;
                    progressed = true;
                    batch_sent += 1;
                    if tripped {
                        brake_tripped = true;
                        break;
                    }
                }
                if self.uplink_pacer.is_empty() {
                    direct_mode = true;
                }
            }
            if batch_sent > 0 {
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
                    direct_mode = false;
                    if self.boundary_fsm.on_transient_io().brake_tripped {
                        brake_tripped = true;
                    }
                }
            }
            if brake_tripped || (batch_enq == 0 && batch_sent == 0) {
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

    fn stage_uplink_pkt<B: L3UdpBatchDriver>(
        &mut self,
        pkt: &[u8],
        batch: &mut B,
    ) -> Result<(bool, bool), VpnError> {
        seal_wire_packet_into(
            &self.keys.tx_key,
            MSG_DATA,
            0,
            self.keys.session_id,
            self.tx_counter,
            pkt,
            &mut self.tx_scratch,
        )?;
        self.tx_counter = self.tx_counter.saturating_add(1);
        let mut brake_tripped = false;
        let mut had_drop = false;
        if !batch.push_send(&self.tx_scratch, self.server_sa) {
            let (sent, drops) = batch.flush_sends(&self.socket);
            if sent > 0 {
                self.last_tx = Instant::now();
                self.boundary_fsm.record_io_ok();
                self.stats.tun_packets_tx = self.stats.tun_packets_tx.saturating_add(sent as u64);
            }
            if drops > 0 {
                had_drop = true;
                self.stats.udp_send_drops = self.stats.udp_send_drops.saturating_add(drops as u64);
                if self.boundary_fsm.on_transient_io().brake_tripped {
                    brake_tripped = true;
                }
            }
            if !batch.push_send(&self.tx_scratch, self.server_sa) {
                let (sent_one, tripped) = self.send_tx_scratch()?;
                if sent_one {
                    self.last_tx = Instant::now();
                    self.stats.tun_packets_tx = self.stats.tun_packets_tx.saturating_add(1);
                } else {
                    had_drop = true;
                    self.stats.udp_send_drops = self.stats.udp_send_drops.saturating_add(1);
                }
                if tripped {
                    brake_tripped = true;
                }
            }
        }
        Ok((brake_tripped, had_drop))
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
