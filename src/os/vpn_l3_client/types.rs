use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime};

use crate::boundary_fsm::L3BoundaryFsm;
use crate::handshake::{BlindPassToken, SessionKeys};
use crate::l3_downlink_qos::L3FlowFairPacer;
use crate::l3_erasure_fec::L3ErasureFecReceiver;
use crate::vpn_l3_proto::{
    format_ipv6, tun_ipv6_from_ipv4, KillSwitchMode, L3SessionParams, DEFAULT_CLIENT_DNS_IPV4,
    DEFAULT_L3_MTU, DEFAULT_L3_UDP_PORT, DEFAULT_TUN_IFACE,
};
use crate::wire_packet::ReplayWindow1024;

use super::consts::{
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_IO_POLL_TIMEOUT, DEFAULT_KEEPALIVE_INTERVAL,
};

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
    pub(super) socket: UdpSocket,
    pub(super) server_sa: SocketAddr,
    pub(super) udp_socket_tuner: Option<fn(&UdpSocket)>,
    pub(super) server_static_pub: [u8; 32],
    pub(super) pq_psk: [u8; 32],
    pub(super) blind_pass: BlindPassToken,
    pub(super) handshake_timeout: Duration,
    pub(super) keys: SessionKeys,
    pub(super) params: L3SessionParams,
    pub(super) tx_counter: u64,
    pub(super) rx_replay: ReplayWindow1024,
    pub(super) keepalive_interval: Duration,
    pub(super) idle_sleep: Duration,
    pub(super) last_tx: Instant,
    pub(super) last_rx: Instant,
    pub(super) last_roam_attempt: Instant,
    pub(super) last_wall_clock: SystemTime,
    pub(super) roam_attempts_since_rx: u32,
    pub(super) epoch: Instant,
    pub(super) tx_scratch: Vec<u8>,
    pub(super) rx_scratch: Vec<u8>,
    pub(super) qos_scratch: Vec<u8>,
    pub(super) rx_gro_buf: Vec<u8>,
    pub(super) rx_gro_ranges: Vec<(usize, usize)>,
    pub(super) uplink_pacer: L3FlowFairPacer,
    pub(super) fec_rx: L3ErasureFecReceiver,
    pub(super) fec_out: Vec<Vec<u8>>,
    pub(super) stats: L3ClientStats,
    pub(super) boundary_fsm: L3BoundaryFsm,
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

/// RAII guard holding Linux TUN routes, DNS state, and `nftables` kill-switch.
/// Dropping the guard automatically executes `teardown_linux_tun_routes` so
/// disconnecting or unwinding on error never leaves the host offline.
pub struct LinuxTunRouteGuard {
    pub(super) config: LinuxTunNetConfig,
    pub(super) endpoint_host_route: Option<String>,
    pub(super) saved_resolv_conf: Option<Vec<u8>>,
    pub(super) used_resolvectl: bool,
    pub(super) nft_table_installed: bool,
    pub(super) routes_applied: bool,
    pub(super) ipv6_routes_installed: bool,
    pub(super) active: bool,
}

/// Managed child process running `blindvpn l3-connect --pass-stdin --iface <iface>`
/// for default-on, zero-flag device-wide TUN + kill-switch from the desktop UI.
///
/// Keeping `stdin` open binds the child's lifetime to this handle: dropping or
/// stopping the handle (or even a crash/SIGKILL of the desktop UI) closes the
/// pipe -> child observes EOF -> OS route/firewall guard atomically restores
/// routes, DNS overrides, and firewall rules.
pub struct L3TunProcessHandle {
    pub(super) child: std::process::Child,
    pub(super) stdin: Option<std::process::ChildStdin>,
    pub(super) iface: String,
    pub(super) active: bool,
    pub(super) last_exit_detail: Option<String>,
}

pub struct SystemProxyGuard {
    pub(super) active: bool,
    #[cfg(target_os = "macos")]
    pub(super) services: Vec<String>,
}

