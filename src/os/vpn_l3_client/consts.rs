use std::time::Duration;

use crate::wire_packet::WIRE_HEADER_LEN;

/// Wall-clock jump threshold detecting OS sleep/wake (macOS `Instant` pauses during sleep).
pub(super) const SLEEP_WAKE_WALL_JUMP_THRESHOLD: Duration = Duration::from_secs(10);

/// Default interval between authenticated Layer-3 keepalive datagrams.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// Default total timeout waiting for `HandshakeResp` over UDP.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default UDP socket poll timeout in the bidirectional TUN pump loop.
pub const DEFAULT_IO_POLL_TIMEOUT: Duration = Duration::from_millis(5);

pub(super) const MAX_TUN_DRAIN_PER_TICK: usize = 1024;
pub(super) const MAX_UDP_DRAIN_PER_TICK: usize = 1024;
pub(super) const CLIENT_UPLINK_MAX_QUEUED_BYTES: usize = 2 * 1024 * 1024;
pub(super) const CLIENT_UPLINK_CODEL_TARGET_US: u64 = 25_000;
pub(super) const CLIENT_UPLINK_CODEL_INTERVAL_US: u64 = 100_000;
pub(super) const WIRE_OVERHEAD_RESERVE: usize = WIRE_HEADER_LEN + 128;
pub(super) const ROAM_REBIND_COOLDOWN: Duration = Duration::from_secs(2);
pub(super) const ROAM_RX_SILENCE_THRESHOLD: Duration = Duration::from_secs(12);


/// Readiness sentinel emitted by `blindvpn l3-connect --pass-stdin` once the
/// kernel TUN device, routes, DNS lock, and OS kill-switch are live.
pub const L3_READY_SENTINEL: &str = "BLINDVPN_L3_READY ";


/// Windows WinINET `ProxyOverride` list keeping local loopback/LAN traffic direct.
pub const WINDOWS_PROXY_BYPASS: &str = "localhost;127.0.0.1;*.localhost;<local>";

/// macOS `networksetup -setproxybypassdomains` list keeping local loopback/LAN traffic direct.
pub const MACOS_PROXY_BYPASS: &[&str] = &["localhost", "127.0.0.1", "*.localhost"];


#[cfg(target_os = "windows")]
pub(super) const WINDOWS_INET_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

