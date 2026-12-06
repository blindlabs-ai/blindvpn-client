#![forbid(unsafe_code)]

//! BlindVPN Layer-3 UDP TUN Client (`:51820`), Atomic Linux `nftables`
//! Kill-Switch, DNS Routing, and RAII Route Rollback Guard.
//!
//! Pure 7-bit ASCII, zero external crates, `#![forbid(unsafe_code)]`.

mod consts;
mod session;
mod sys_proxy;
mod tun_runner;
mod types;

pub use consts::{
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_IO_POLL_TIMEOUT, DEFAULT_KEEPALIVE_INTERVAL,
    L3_READY_SENTINEL, MACOS_PROXY_BYPASS, WINDOWS_PROXY_BYPASS,
};
pub use session::{is_roamable_udp_err, run_l3_client_loop};
pub use sys_proxy::{
    clear_stale_system_proxy, is_blindvpn_macos_proxy_status, is_blindvpn_windows_proxy_reg,
    set_wininet_refresh_hook,
};
pub use tun_runner::{
    apply_linux_tun_routes, build_l3_connect_args, build_linux_route_plan,
    build_nftables_killswitch_ruleset, parse_ip_route_get, parse_ready_sentinel_iface,
    teardown_linux_tun_routes, try_build_nftables_killswitch_ruleset,
    try_build_nftables_killswitch_ruleset_with_mode,
};
pub use types::{
    L3ClientConfig, L3ClientStats, L3TunProcessHandle, L3UdpClient, LinuxTunNetConfig,
    LinuxTunRouteGuard, SystemProxyGuard,
};
