#![forbid(unsafe_code)]

//! macOS Layer-3 `utun` route, DNS, BSD `pf` kill-switch planners, and RAII
//! teardown guard.
//!
//! Pure 7-bit ASCII, zero external crates, `#![forbid(unsafe_code)]`.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::vpn_l3_proto::{
    format_ipv6, tun_ipv6_from_ipv4, KillSwitchMode, L3SessionParams, DEFAULT_CLIENT_DNS_IPV4,
    DEFAULT_L3_MTU, DEFAULT_L3_UDP_PORT,
};
use crate::VpnError;

/// macOS `pf` anchor name dedicated to the BlindVPN L3 kill-switch.
pub const MACOS_PF_ANCHOR: &str = "com.apple/blindvpn";

/// macOS `scutil` dynamic-store DNS key used to capture resolvers cleanly.
pub const MACOS_SCUTIL_DNS_KEY: &str = "State:/Network/Service/BlindVPN/DNS";

/// Standard macOS hosts file path.
pub const MACOS_HOSTS_PATH: &str = "/etc/hosts";

/// Start marker for BlindVPN's managed `/etc/hosts` loopback block.
pub const BLINDVPN_HOSTS_START: &str = "# BLINDVPN_LOCALHOST_START";

/// End marker for BlindVPN's managed `/etc/hosts` loopback block.
pub const BLINDVPN_HOSTS_END: &str = "# BLINDVPN_LOCALHOST_END";

static HOSTS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Network configuration parameters for a macOS Layer-3 `utun` session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosTunNetConfig {
    pub tun_iface: String,
    pub assigned_ipv4: [u8; 4],
    pub assigned_ipv6: [u8; 16],
    pub dns_ipv4: [u8; 4],
    pub mtu: u16,
    pub vpn_endpoint_ip: String,
    pub vpn_port: u16,
    pub kill_switch_mode: KillSwitchMode,
}

impl MacosTunNetConfig {
    pub fn from_session_params(
        tun_iface: &str,
        vpn_endpoint_ip: &str,
        vpn_port: u16,
        params: &L3SessionParams,
    ) -> Self {
        Self {
            tun_iface: tun_iface.to_owned(),
            assigned_ipv4: params.assigned_ipv4,
            assigned_ipv6: tun_ipv6_from_ipv4(params.assigned_ipv4),
            dns_ipv4: params.dns_ipv4,
            mtu: params.mtu,
            vpn_endpoint_ip: vpn_endpoint_ip.to_owned(),
            vpn_port,
            kill_switch_mode: KillSwitchMode::Off,
        }
    }

    pub fn from_session_params_with_mode(
        tun_iface: &str,
        vpn_endpoint_ip: &str,
        vpn_port: u16,
        params: &L3SessionParams,
        kill_switch_mode: KillSwitchMode,
    ) -> Self {
        let mut cfg = Self::from_session_params(tun_iface, vpn_endpoint_ip, vpn_port, params);
        cfg.kill_switch_mode = kill_switch_mode;
        cfg
    }
}

impl Default for MacosTunNetConfig {
    fn default() -> Self {
        let assigned_ipv4 = [10, 66, 0, 2];
        Self {
            tun_iface: "utun0".to_owned(),
            assigned_ipv4,
            assigned_ipv6: tun_ipv6_from_ipv4(assigned_ipv4),
            dns_ipv4: DEFAULT_CLIENT_DNS_IPV4,
            mtu: DEFAULT_L3_MTU,
            vpn_endpoint_ip: String::new(),
            vpn_port: DEFAULT_L3_UDP_PORT,
            kill_switch_mode: KillSwitchMode::Off,
        }
    }
}

/// Validates a macOS kernel `utun` interface name (`utun0`..`utun255`).
/// Rejects `lo0`, non-`utun` interfaces, whitespace, and any injection characters.
pub fn validate_macos_utun_iface(iface: &str) -> Result<&str, VpnError> {
    if iface.is_empty() || !iface.is_ascii() || iface != iface.trim() {
        return Err(VpnError::InvalidInput);
    }
    let suffix = iface.strip_prefix("utun").ok_or(VpnError::InvalidInput)?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VpnError::InvalidInput);
    }
    if suffix.len() > 1 && suffix.starts_with('0') {
        return Err(VpnError::InvalidInput);
    }
    let _unit: u8 = suffix.parse().map_err(|_| VpnError::InvalidInput)?;
    Ok(iface)
}

/// Strictly validates a macOS endpoint, gateway, or DNS IP address string.
/// Rejects whitespace, control chars, non-ASCII, unspecified (`0.0.0.0`/`::`),
/// multicast, and any command/rule injection characters.
pub fn validate_macos_ip(raw: &str) -> Result<IpAddr, VpnError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(VpnError::InvalidInput);
    }
    match raw.parse::<IpAddr>() {
        Ok(ip) if !ip.is_unspecified() && !ip.is_multicast() => Ok(ip),
        _ => Err(VpnError::InvalidInput),
    }
}

fn is_valid_macos_iface_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 16
        && scope.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && scope
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates a macOS default gateway string, accepting unscoped IPv4/IPv6 addresses
/// and scoped IPv6 link-local gateways (e.g. `fe80::1%en0` from `route -n get -inet6 default`).
/// Fails closed on injection characters, invalid scopes, or scoped IPv4 addresses.
pub fn validate_macos_gateway(raw: &str) -> Result<(IpAddr, String), VpnError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(VpnError::InvalidInput);
    }
    if let Some((ip_part, scope_part)) = raw.split_once('%') {
        if scope_part.contains('%') || !is_valid_macos_iface_scope(scope_part) {
            return Err(VpnError::InvalidInput);
        }
        let v6: Ipv6Addr = ip_part.parse().map_err(|_| VpnError::InvalidInput)?;
        if v6.is_unspecified() || v6.is_multicast() || v6.is_loopback() {
            return Err(VpnError::InvalidInput);
        }
        return Ok((IpAddr::V6(v6), format!("{v6}%{scope_part}")));
    }
    let ip = validate_macos_ip(raw)?;
    Ok((ip, ip.to_string()))
}

/// Parses `route -n get default` / `route -n get -inet6 default` stdout into `(gateway, interface)`.
pub fn parse_macos_route_get(stdout: &str) -> (Option<String>, Option<String>) {
    let mut gateway: Option<String> = None;
    let mut interface: Option<String> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("gateway:") {
            if gateway.is_none() {
                let candidate = rest.trim();
                if let Ok((_, canon)) = validate_macos_gateway(candidate) {
                    gateway = Some(canon);
                }
            }
        } else if let Some(rest) = line.strip_prefix("interface:") {
            if interface.is_none() {
                let candidate = rest.trim();
                if is_valid_macos_iface_scope(candidate) {
                    interface = Some(candidate.to_owned());
                }
            }
        }
    }

    (gateway, interface)
}

/// Parses `networksetup -listallnetworkservices` stdout into enabled service names.
pub fn parse_macos_network_services(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in stdout.lines().skip(1) {
        let svc = line.trim();
        if svc.is_empty() || svc.starts_with('*') || !svc.is_ascii() {
            continue;
        }
        if svc.bytes().any(|b| b.is_ascii_control()) {
            continue;
        }
        out.push(svc.to_owned());
    }
    out
}

/// Parses `networksetup -getdnsservers <service>` stdout for exact restoration.
pub fn parse_macos_dns_servers(stdout: &str) -> Vec<String> {
    if stdout.contains("There aren't any DNS Servers set") {
        return vec!["Empty".to_owned()];
    }
    let mut ips = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Ok(ip) = validate_macos_ip(trimmed) {
            ips.push(ip.to_string());
        }
    }
    if ips.is_empty() {
        vec!["Empty".to_owned()]
    } else {
        ips
    }
}

/// Returns `true` when a macOS network service has only the VPN tunnel DNS
/// (e.g. `10.66.0.1`) configured, indicating a stale pin left behind after a
/// prior `SIGKILL` crash without an active `utun` interface.
pub fn should_reset_stale_vpn_dns(servers: &[String], vpn_dns: &str) -> bool {
    let target = vpn_dns.trim();
    if target.is_empty() || servers.is_empty() {
        return false;
    }
    servers.iter().all(|s| s.trim() == target)
}

/// Pre-flight recovery for stale macOS DNS left pinned to `vpn_dns` after an
/// unclean `SIGKILL` exit: resets any affected service cleanly back to DHCP (`Empty`).
fn recover_stale_macos_vpn_dns(vpn_dns: &str) {
    let Ok(list_out) = run_macos_tool("networksetup", &["-listallnetworkservices".to_owned()])
    else {
        return;
    };
    let mut recovered = false;
    for svc in parse_macos_network_services(&list_out) {
        if let Ok(cur_out) =
            run_macos_tool("networksetup", &["-getdnsservers".to_owned(), svc.clone()])
        {
            let servers = parse_macos_dns_servers(&cur_out);
            if should_reset_stale_vpn_dns(&servers, vpn_dns) {
                let _ = run_macos_tool(
                    "networksetup",
                    &["-setdnsservers".to_owned(), svc, "Empty".to_owned()],
                );
                recovered = true;
            }
        }
    }
    if recovered {
        flush_macos_dns_cache();
    }
}

/// Validates inputs and emits a mode-aware BSD `pf` anchor ruleset for macOS.
///
/// - `KillSwitchMode::Off`: returns `Ok(None)` so zero `pf` rules are installed.
/// - `KillSwitchMode::Standard`: dual-stack IPv4+IPv6 tunnel egress, Tailscale
///   MagicDNS + overlay + RFC1918 LAN + AirDrop, while blocking all other
///   non-tunnel DNS (`53`/`853`) and public IPv4/IPv6 leaks.
/// - `KillSwitchMode::StrictLockdown`: omits MagicDNS, LAN, and Tailscale
///   subnets, permitting only `lo0`, `tun_iface` IPv4+IPv6, VPN endpoint, and DHCP.
pub fn try_build_macos_pf_killswitch_ruleset_with_mode(
    vpn_endpoint_ip: &str,
    vpn_port: u16,
    tun_iface: &str,
    dns_ip: &str,
    mode: KillSwitchMode,
) -> Result<Option<String>, VpnError> {
    if vpn_port == 0 {
        return Err(VpnError::InvalidInput);
    }
    let iface = validate_macos_utun_iface(tun_iface)?;
    let ep = validate_macos_ip(vpn_endpoint_ip)?;
    let _dns = validate_macos_ip(dns_ip)?;

    if mode == KillSwitchMode::Off {
        return Ok(None);
    }

    let mut rules = String::new();
    rules.push_str("block return out all\n");
    rules.push_str("pass quick on lo0 all\n");
    rules.push_str(&format!("pass quick on {iface} all\n"));
    rules.push_str(&format!(
        "pass out quick proto udp to {ep} port {vpn_port}\n"
    ));
    rules.push_str(&format!("pass out quick proto tcp to {ep} port 443\n"));
    rules.push_str("pass out quick proto udp from any port 68 to any port 67\n");
    rules.push_str("pass out quick inet6 proto udp from any port 546 to any port 547\n");

    if mode == KillSwitchMode::Standard {
        rules.push_str("pass out quick inet6 proto ipv6-icmp to { fe80::/10, ff02::/16 }\n");
        rules.push_str("pass out quick inet proto { udp, tcp } to 100.100.100.100 port 53\n");
        rules.push_str("pass out quick inet6 proto { udp, tcp } to fd7a:115c:a1e0::53 port 53\n");
    }

    rules.push_str("block return out quick proto { udp, tcp } to any port { 53, 853 }\n");

    if mode == KillSwitchMode::Standard {
        rules.push_str(
            "pass out quick inet to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/24 }\n",
        );
        rules.push_str(
            "pass out quick inet6 to { fe80::/10, fd7a:115c:a1e0::/48, ff02::/16 }\n",
        );
    }

    Ok(Some(rules))
}

/// Validates inputs and emits a leak-proof BSD `pf` anchor ruleset for macOS
/// using `KillSwitchMode::Standard` (backward-compatible 4-argument entry point).
pub fn try_build_macos_pf_killswitch_ruleset(
    vpn_endpoint_ip: &str,
    vpn_port: u16,
    tun_iface: &str,
    dns_ip: &str,
) -> Result<String, VpnError> {
    let rules = try_build_macos_pf_killswitch_ruleset_with_mode(
        vpn_endpoint_ip,
        vpn_port,
        tun_iface,
        dns_ip,
        KillSwitchMode::Standard,
    )?;
    Ok(rules.unwrap_or_default())
}

/// Safe wrapper returning an empty string when `try_build_macos_pf_killswitch_ruleset`
/// rejects invalid or injected inputs.
pub fn build_macos_pf_killswitch_ruleset(
    vpn_endpoint_ip: &str,
    vpn_port: u16,
    tun_iface: &str,
    dns_ip: &str,
) -> String {
    try_build_macos_pf_killswitch_ruleset(vpn_endpoint_ip, vpn_port, tun_iface, dns_ip)
        .unwrap_or_default()
}

/// Builds the deterministic dual-stack macOS `route` + `ifconfig` command plan.
///
/// Enforces anti-loop ordering: pins `<vpn_endpoint_ip>` via `<orig_gw>` BEFORE
/// configuring IPv4/IPv6 on `<utun>` and adding split default routes `0.0.0.0/1`,
/// `128.0.0.0/1`, `::/1`, and `8000::/1`.
pub fn build_macos_route_plan(
    cfg: &MacosTunNetConfig,
    orig_gw: Option<&str>,
) -> Result<Vec<(String, Vec<String>)>, VpnError> {
    let iface = validate_macos_utun_iface(&cfg.tun_iface)?;
    let ep = validate_macos_ip(&cfg.vpn_endpoint_ip)?;
    if cfg.mtu < 1280 || cfg.mtu > 9000 || cfg.vpn_port == 0 {
        return Err(VpnError::InvalidInput);
    }
    let assigned_ip = Ipv4Addr::from(cfg.assigned_ipv4);
    let assigned_ip6 = Ipv6Addr::from(cfg.assigned_ipv6);
    let dns_ip = Ipv4Addr::from(cfg.dns_ipv4);
    if assigned_ip.is_unspecified()
        || assigned_ip.is_multicast()
        || assigned_ip6.is_unspecified()
        || assigned_ip6.is_multicast()
        || assigned_ip6.is_loopback()
        || dns_ip.is_unspecified()
        || dns_ip.is_multicast()
    {
        return Err(VpnError::InvalidInput);
    }
    let assigned_v6_str = format_ipv6(cfg.assigned_ipv6);

    // Fail closed when orig_gw is absent (e.g., `link#N` direct route): installing
    // `0.0.0.0/1` + `128.0.0.0/1` or `::/1` + `8000::/1` without pinning an endpoint
    // bypass route via the underlying default gateway would cause a routing loop.
    let gw_raw = orig_gw.ok_or(VpnError::InvalidInput)?;
    let (gw, gw_canon) = validate_macos_gateway(gw_raw)?;

    let mut plan: Vec<(String, Vec<String>)> = Vec::new();
    match (ep, gw) {
        (IpAddr::V4(ep4), IpAddr::V4(_)) => {
            plan.push((
                "route".to_owned(),
                vec![
                    "-n".to_owned(),
                    "add".to_owned(),
                    "-host".to_owned(),
                    ep4.to_string(),
                    gw_canon,
                ],
            ));
        }
        (IpAddr::V6(ep6), IpAddr::V6(_)) => {
            plan.push((
                "route".to_owned(),
                vec![
                    "-n".to_owned(),
                    "add".to_owned(),
                    "-host".to_owned(),
                    "-inet6".to_owned(),
                    ep6.to_string(),
                    gw_canon,
                ],
            ));
        }
        _ => return Err(VpnError::InvalidInput),
    }

    plan.push((
        "ifconfig".to_owned(),
        vec![
            iface.to_owned(),
            "inet".to_owned(),
            assigned_ip.to_string(),
            dns_ip.to_string(),
            "netmask".to_owned(),
            "255.255.255.0".to_owned(),
            "mtu".to_owned(),
            cfg.mtu.to_string(),
            "up".to_owned(),
        ],
    ));
    plan.push((
        "route".to_owned(),
        vec![
            "-n".to_owned(),
            "add".to_owned(),
            "-net".to_owned(),
            "0.0.0.0/1".to_owned(),
            "-interface".to_owned(),
            iface.to_owned(),
        ],
    ));
    plan.push((
        "route".to_owned(),
        vec![
            "-n".to_owned(),
            "add".to_owned(),
            "-net".to_owned(),
            "128.0.0.0/1".to_owned(),
            "-interface".to_owned(),
            iface.to_owned(),
        ],
    ));
    plan.push((
        "ifconfig".to_owned(),
        vec![
            iface.to_owned(),
            "inet6".to_owned(),
            assigned_v6_str,
            "prefixlen".to_owned(),
            "64".to_owned(),
            "alias".to_owned(),
        ],
    ));
    plan.push((
        "route".to_owned(),
        vec![
            "-n".to_owned(),
            "add".to_owned(),
            "-inet6".to_owned(),
            "::/1".to_owned(),
            "-interface".to_owned(),
            iface.to_owned(),
        ],
    ));
    plan.push((
        "route".to_owned(),
        vec![
            "-n".to_owned(),
            "add".to_owned(),
            "-inet6".to_owned(),
            "8000::/1".to_owned(),
            "-interface".to_owned(),
            iface.to_owned(),
        ],
    ));

    Ok(plan)
}

/// RAII guard holding macOS `utun` routes, per-service DNS state, and BSD `pf`
/// anchor kill-switch. Dropping automatically executes `teardown_macos_tun_routes`.
pub struct MacosTunRouteGuard {
    config: MacosTunNetConfig,
    endpoint_host_route: Option<IpAddr>,
    saved_dns_services: Vec<(String, Vec<String>)>,
    scutil_dns_applied: bool,
    hosts_loopback_applied: bool,
    hosts_path: PathBuf,
    pf_anchor_applied: bool,
    pf_token: Option<String>,
    routes_applied: bool,
    active: bool,
}

impl MacosTunRouteGuard {
    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn config(&self) -> &MacosTunNetConfig {
        &self.config
    }
}

impl Drop for MacosTunRouteGuard {
    fn drop(&mut self) {
        let _ = teardown_macos_tun_routes(self);
    }
}

fn resolve_macos_cmd(prog: &str) -> &str {
    match prog {
        "route" if Path::new("/sbin/route").exists() => "/sbin/route",
        "ifconfig" if Path::new("/sbin/ifconfig").exists() => "/sbin/ifconfig",
        "pfctl" if Path::new("/sbin/pfctl").exists() => "/sbin/pfctl",
        "networksetup" if Path::new("/usr/sbin/networksetup").exists() => "/usr/sbin/networksetup",
        "scutil" if Path::new("/usr/sbin/scutil").exists() => "/usr/sbin/scutil",
        "dscacheutil" if Path::new("/usr/bin/dscacheutil").exists() => "/usr/bin/dscacheutil",
        "killall" if Path::new("/usr/bin/killall").exists() => "/usr/bin/killall",
        _ => prog,
    }
}

fn exec_macos_cmd(
    prog: &str,
    args: &[&str],
    stdin_data: Option<&str>,
) -> Result<(String, String), VpnError> {
    let bin = resolve_macos_cmd(prog);
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| VpnError::IoError(format!("{prog} exec failed: {e}")))?;
    if let Some(payload) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(payload.as_bytes())
                .map_err(|e| VpnError::IoError(format!("{prog} stdin write failed: {e}")))?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| VpnError::IoError(format!("{prog} wait failed: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(VpnError::IoError(format!(
            "{prog} {} failed: {}",
            args.join(" "),
            err.trim()
        )));
    }
    Ok((
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn run_macos_tool(prog: &str, args: &[String]) -> Result<String, VpnError> {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (stdout, _) = exec_macos_cmd(prog, &refs, None)?;
    Ok(stdout)
}

/// Parses the `Token : <num>` reference printed by `pfctl -E` (stdout or stderr).
pub fn parse_pfctl_token(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Token") {
            let tok = rest.trim_start_matches([':', ' ', '\t']).trim();
            if !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Some(tok.to_owned());
            }
        }
    }
    None
}

fn flush_macos_dns_cache() {
    let _ = Command::new(resolve_macos_cmd("dscacheutil"))
        .arg("-flushcache")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new(resolve_macos_cmd("killall"))
        .args(["-HUP", "mDNSResponder"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn discover_macos_default_gateway(is_ipv6: bool) -> Option<String> {
    let args: Vec<String> = if is_ipv6 {
        vec![
            "-n".to_owned(),
            "get".to_owned(),
            "-inet6".to_owned(),
            "default".to_owned(),
        ]
    } else {
        vec!["-n".to_owned(), "get".to_owned(), "default".to_owned()]
    };
    let out = run_macos_tool("route", &args).ok()?;
    parse_macos_route_get(&out).0
}

/// Builds the `scutil` dynamic-store script that pins macOS DNS resolution
/// onto the `utun` tunnel interface (preventing ISP IPv6/DHCPv6 RDNSS leaks).
pub fn build_macos_scutil_dns_setup_script(
    tun_iface: &str,
    dns_ipv4: [u8; 4],
) -> Result<String, VpnError> {
    let iface = validate_macos_utun_iface(tun_iface)?;
    let dns_ip = Ipv4Addr::from(dns_ipv4);
    if dns_ip.is_unspecified() || dns_ip.is_multicast() {
        return Err(VpnError::InvalidInput);
    }
    Ok(format!(
        "open\nd.init\nd.add ServerAddresses * {dns_ip}\nd.add SupplementalMatchDomains * \"\"\nd.add InterfaceName {iface}\nset {MACOS_SCUTIL_DNS_KEY}\nquit\n"
    ))
}

/// Builds the `scutil` dynamic-store teardown script removing BlindVPN's
/// transient DNS resolver dictionary cleanly.
pub fn build_macos_scutil_dns_teardown_script() -> String {
    format!("open\nremove {MACOS_SCUTIL_DNS_KEY}\nquit\n")
}

/// Strips any `# BLINDVPN_LOCALHOST_START`..`# BLINDVPN_LOCALHOST_END` block from `existing`.
pub fn strip_macos_hosts_loopback_block(existing: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut in_block = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == BLINDVPN_HOSTS_START {
            in_block = true;
            continue;
        }
        if in_block {
            if trimmed == BLINDVPN_HOSTS_END {
                in_block = false;
            }
            continue;
        }
        kept.push(line);
    }
    if kept.is_empty() {
        return String::new();
    }
    let mut out = kept.join("\n");
    out.push('\n');
    out
}

/// Idempotently inserts the BlindOps loopback block into `/etc/hosts` content.
pub fn upsert_macos_hosts_loopback_block(existing: &str) -> String {
    let mut out = strip_macos_hosts_loopback_block(existing);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(BLINDVPN_HOSTS_START);
    out.push('\n');
    out.push_str("127.0.0.1 blindops.localhost ops.blind.localhost\n");
    out.push_str("::1 blindops.localhost ops.blind.localhost\n");
    out.push_str(BLINDVPN_HOSTS_END);
    out.push('\n');
    out
}

fn write_hosts_file_atomic(path: &Path, content: &str, mode_override: Option<u32>) -> Result<(), VpnError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = HOSTS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".blindvpn_hosts.{}.{seq}.tmp", std::process::id());
    let tmp_path = parent.join(tmp_name);
    let mut file = fs::File::create(&tmp_path)
        .map_err(|e| VpnError::IoError(format!("hosts tmp create failed: {e}")))?;
    if let Err(e) = file.write_all(content.as_bytes()).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(VpnError::IoError(format!("hosts tmp write failed: {e}")));
    }
    drop(file);
    #[cfg(unix)]
    {
        let mode = mode_override.unwrap_or(0o644);
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode_override;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VpnError::IoError(format!("hosts rename failed: {e}")));
    }
    Ok(())
}

fn read_hosts_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Atomically and idempotently installs the BlindOps loopback block at `path`.
pub fn apply_macos_hosts_loopback_block_at(path: &Path) -> Result<(), VpnError> {
    let existing = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(VpnError::IoError(format!("hosts read failed: {e}"))),
    };
    let updated = upsert_macos_hosts_loopback_block(&existing);
    if updated == existing {
        return Ok(());
    }
    let mode = read_hosts_mode(path);
    write_hosts_file_atomic(path, &updated, mode)
}

/// Atomically removes any managed BlindOps loopback block from `path`.
pub fn remove_macos_hosts_loopback_block_at(path: &Path) -> Result<(), VpnError> {
    let existing = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(VpnError::IoError(format!("hosts read failed: {e}"))),
    };
    let cleaned = strip_macos_hosts_loopback_block(&existing);
    if cleaned == existing {
        return Ok(());
    }
    let mode = read_hosts_mode(path);
    write_hosts_file_atomic(path, &cleaned, mode)
}

fn configure_macos_dns(
    tun_iface: &str,
    dns_ip: &str,
    dns_ipv4: [u8; 4],
    guard: &mut MacosTunRouteGuard,
) -> Result<(), VpnError> {
    let scutil_script = build_macos_scutil_dns_setup_script(tun_iface, dns_ipv4)?;
    let list_out = run_macos_tool("networksetup", &["-listallnetworkservices".to_owned()])?;
    let services = parse_macos_network_services(&list_out);
    for svc in services {
        let cur_out = run_macos_tool(
            "networksetup",
            &["-getdnsservers".to_owned(), svc.clone()],
        )?;
        let parsed = parse_macos_dns_servers(&cur_out);
        let prev = if should_reset_stale_vpn_dns(&parsed, dns_ip) {
            vec!["Empty".to_owned()]
        } else {
            parsed
        };
        run_macos_tool(
            "networksetup",
            &[
                "-setdnsservers".to_owned(),
                svc.clone(),
                dns_ip.to_owned(),
            ],
        )?;
        guard.saved_dns_services.push((svc, prev));
    }
    if exec_macos_cmd("scutil", &[], Some(&scutil_script)).is_ok() {
        guard.scutil_dns_applied = true;
    }
    match apply_macos_hosts_loopback_block_at(&guard.hosts_path) {
        Ok(()) => {
            guard.hosts_loopback_applied = true;
        }
        Err(e) => {
            eprintln!("blindvpn-macos: warning: failed to install /etc/hosts loopback block: {e:?}");
        }
    }
    flush_macos_dns_cache();
    Ok(())
}

/// Builds the deterministic dual-stack macOS teardown command sequence for
/// `route` and `ifconfig`, removing IPv4 and IPv6 split default routes,
/// the endpoint host route (if any), the IPv6 alias, and bringing `iface` down.
pub fn build_macos_teardown_route_commands(
    tun_iface: &str,
    assigned_ipv6: [u8; 16],
    endpoint_host_route: Option<IpAddr>,
) -> Result<Vec<(String, Vec<String>)>, VpnError> {
    let iface = validate_macos_utun_iface(tun_iface)?;
    let assigned_v6_str = format_ipv6(assigned_ipv6);
    let mut cmds = vec![
        (
            "route".to_owned(),
            vec![
                "-n".to_owned(),
                "delete".to_owned(),
                "-net".to_owned(),
                "0.0.0.0/1".to_owned(),
                "-interface".to_owned(),
                iface.to_owned(),
            ],
        ),
        (
            "route".to_owned(),
            vec![
                "-n".to_owned(),
                "delete".to_owned(),
                "-net".to_owned(),
                "128.0.0.0/1".to_owned(),
                "-interface".to_owned(),
                iface.to_owned(),
            ],
        ),
        (
            "route".to_owned(),
            vec![
                "-n".to_owned(),
                "delete".to_owned(),
                "-inet6".to_owned(),
                "::/1".to_owned(),
                "-interface".to_owned(),
                iface.to_owned(),
            ],
        ),
        (
            "route".to_owned(),
            vec![
                "-n".to_owned(),
                "delete".to_owned(),
                "-inet6".to_owned(),
                "8000::/1".to_owned(),
                "-interface".to_owned(),
                iface.to_owned(),
            ],
        ),
    ];
    if let Some(ep) = endpoint_host_route {
        let args = match ep {
            IpAddr::V4(v4) => vec![
                "-n".to_owned(),
                "delete".to_owned(),
                "-host".to_owned(),
                v4.to_string(),
            ],
            IpAddr::V6(v6) => vec![
                "-n".to_owned(),
                "delete".to_owned(),
                "-host".to_owned(),
                "-inet6".to_owned(),
                v6.to_string(),
            ],
        };
        cmds.push(("route".to_owned(), args));
    }
    cmds.push((
        "ifconfig".to_owned(),
        vec![
            iface.to_owned(),
            "inet6".to_owned(),
            assigned_v6_str,
            "delete".to_owned(),
        ],
    ));
    cmds.push(("ifconfig".to_owned(), vec![iface.to_owned(), "down".to_owned()]));
    Ok(cmds)
}

/// Atomically configures macOS `utun` dual-stack IPv4+IPv6 routes, endpoint
/// bypass route, per-service DNS lock, and optional BSD `pf` kill-switch anchor.
/// In `KillSwitchMode::Off`, `pfctl` is skipped completely.
/// Rolls back cleanly on any error and returns an RAII `MacosTunRouteGuard`.
pub fn apply_macos_tun_routes(cfg: &MacosTunNetConfig) -> Result<MacosTunRouteGuard, VpnError> {
    let iface = validate_macos_utun_iface(&cfg.tun_iface)?.to_owned();
    let endpoint = validate_macos_ip(&cfg.vpn_endpoint_ip)?;
    let dns_ip_str = Ipv4Addr::from(cfg.dns_ipv4).to_string();
    let ruleset = try_build_macos_pf_killswitch_ruleset_with_mode(
        &cfg.vpn_endpoint_ip,
        cfg.vpn_port,
        &iface,
        &dns_ip_str,
        cfg.kill_switch_mode,
    )?;

    let orig_gw = discover_macos_default_gateway(endpoint.is_ipv6());
    let plan = build_macos_route_plan(cfg, orig_gw.as_deref())?;
    recover_stale_macos_vpn_dns(&dns_ip_str);

    let mut guard = MacosTunRouteGuard {
        config: cfg.clone(),
        endpoint_host_route: if orig_gw.is_some() {
            Some(endpoint)
        } else {
            None
        },
        saved_dns_services: Vec::new(),
        scutil_dns_applied: false,
        hosts_loopback_applied: false,
        hosts_path: PathBuf::from(MACOS_HOSTS_PATH),
        pf_anchor_applied: false,
        pf_token: None,
        routes_applied: false,
        active: true,
    };

    for (prog, args) in &plan {
        if let Err(err) = run_macos_tool(prog, args) {
            let _ = teardown_macos_tun_routes(&mut guard);
            return Err(err);
        }
        guard.routes_applied = true;
    }

    if let Err(err) = configure_macos_dns(&iface, &dns_ip_str, cfg.dns_ipv4, &mut guard) {
        let _ = teardown_macos_tun_routes(&mut guard);
        return Err(err);
    }

    if let Some(pf_rules) = ruleset {
        if let Err(err) =
            exec_macos_cmd("pfctl", &["-a", MACOS_PF_ANCHOR, "-f", "-"], Some(&pf_rules))
        {
            let _ = teardown_macos_tun_routes(&mut guard);
            return Err(err);
        }
        guard.pf_anchor_applied = true;

        match exec_macos_cmd("pfctl", &["-E"], None) {
            Ok((stdout, stderr)) => {
                guard.pf_token = parse_pfctl_token(&stderr).or_else(|| parse_pfctl_token(&stdout));
            }
            Err(_) => {
                let _ = run_macos_tool("pfctl", &["-e".to_owned()]);
            }
        }
    }

    Ok(guard)
}

/// Idempotently flushes the macOS `pf` kill-switch anchor (if applied), restores
/// saved `networksetup` DNS servers, flushes `dscacheutil`, and removes dual-stack TUN routes.
pub fn teardown_macos_tun_routes(guard: &mut MacosTunRouteGuard) -> Result<(), VpnError> {
    if !guard.active {
        return Ok(());
    }
    guard.active = false;

    let mut first_err: Option<VpnError> = None;

    if guard.pf_anchor_applied {
        if let Err(e) = run_macos_tool(
            "pfctl",
            &[
                "-a".to_owned(),
                MACOS_PF_ANCHOR.to_owned(),
                "-F".to_owned(),
                "all".to_owned(),
            ],
        ) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        if let Some(tok) = guard.pf_token.take() {
            let _ = run_macos_tool("pfctl", &["-X".to_owned(), tok]);
        }
        guard.pf_anchor_applied = false;
    }

    if guard.scutil_dns_applied {
        let teardown_script = build_macos_scutil_dns_teardown_script();
        if let Err(e) = exec_macos_cmd("scutil", &[], Some(&teardown_script)) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        guard.scutil_dns_applied = false;
    }

    for (svc, servers) in guard.saved_dns_services.drain(..) {
        let mut args = vec!["-setdnsservers".to_owned(), svc];
        args.extend(servers);
        if let Err(e) = run_macos_tool("networksetup", &args) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    if guard.hosts_loopback_applied {
        if let Err(e) = remove_macos_hosts_loopback_block_at(&guard.hosts_path) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        guard.hosts_loopback_applied = false;
    }
    flush_macos_dns_cache();

    if guard.routes_applied {
        let ep_route = guard.endpoint_host_route.take();
        if let Ok(cmds) = build_macos_teardown_route_commands(
            &guard.config.tun_iface,
            guard.config.assigned_ipv6,
            ep_route,
        ) {
            for (prog, args) in &cmds {
                let _ = run_macos_tool(prog, args);
            }
        }
        guard.routes_applied = false;
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_hosts_path(tag: &str) -> PathBuf {
        let seq = HOSTS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "blindvpn_macos_hosts_{tag}_{}_{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn hosts_loopback_block_is_idempotent_and_preserves_existing_lines() {
        let base = concat!(
            "##\n",
            "# Host Database\n",
            "127.0.0.1\tlocalhost\n",
            "255.255.255.255\tbroadcasthost\n",
            "::1             localhost\n",
        );
        let once = upsert_macos_hosts_loopback_block(base);
        let twice = upsert_macos_hosts_loopback_block(&once);
        assert_eq!(once, twice);
        assert_ne!(once, base);
        assert_eq!(once.matches(BLINDVPN_HOSTS_START).count(), 1);
        assert_eq!(once.matches(BLINDVPN_HOSTS_END).count(), 1);
        assert!(once.contains("127.0.0.1 blindops.localhost ops.blind.localhost\n"));
        assert!(once.contains("::1 blindops.localhost ops.blind.localhost\n"));
        assert!(once.contains("127.0.0.1\tlocalhost\n"));
        assert!(once.contains("::1             localhost\n"));

        let stripped = strip_macos_hosts_loopback_block(&twice);
        assert_eq!(stripped, base);
        assert_ne!(stripped, twice);
        assert!(!stripped.contains("blindops.localhost"));
        assert!(!stripped.contains(BLINDVPN_HOSTS_START));
    }

    #[test]
    fn hosts_loopback_file_apply_remove_and_error_paths() {
        let path = temp_hosts_path("apply_remove");
        let original = "127.0.0.1\tlocalhost\n::1\tlocalhost\n";
        fs::write(&path, original).expect("seed temp hosts");

        apply_macos_hosts_loopback_block_at(&path).expect("first apply");
        let after_first = fs::read_to_string(&path).expect("read after first");
        assert_ne!(after_first, original);
        assert!(after_first.contains(BLINDVPN_HOSTS_START));
        assert!(after_first.contains("127.0.0.1 blindops.localhost ops.blind.localhost"));
        assert!(after_first.contains("::1 blindops.localhost ops.blind.localhost"));

        apply_macos_hosts_loopback_block_at(&path).expect("second idempotent apply");
        let after_second = fs::read_to_string(&path).expect("read after second");
        assert_eq!(after_second, after_first);
        assert_eq!(after_second.matches(BLINDVPN_HOSTS_START).count(), 1);

        #[cfg(unix)]
        {
            let mode = fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644);
        }

        remove_macos_hosts_loopback_block_at(&path).expect("remove");
        let after_remove = fs::read_to_string(&path).expect("read after remove");
        assert_eq!(after_remove, original);
        assert_ne!(after_remove, after_first);

        let _ = fs::remove_file(&path);
        remove_macos_hosts_loopback_block_at(&path).expect("missing file remove is noop");

        let missing_dir_hosts = PathBuf::from("/nonexistent_blindvpn_test_dir/hosts");
        assert!(apply_macos_hosts_loopback_block_at(&missing_dir_hosts).is_err());
    }

    #[test]
    fn macos_tun_route_guard_drop_removes_hosts_loopback_block() {
        let path = temp_hosts_path("guard_drop");
        let original = "127.0.0.1\tlocalhost\n";
        fs::write(&path, original).expect("seed temp hosts");
        apply_macos_hosts_loopback_block_at(&path).expect("apply before guard");
        let applied = fs::read_to_string(&path).expect("read applied");
        assert_ne!(applied, original);
        assert!(applied.contains("blindops.localhost"));

        {
            let guard = MacosTunRouteGuard {
                config: MacosTunNetConfig::default(),
                endpoint_host_route: None,
                saved_dns_services: Vec::new(),
                scutil_dns_applied: false,
                hosts_loopback_applied: true,
                hosts_path: path.clone(),
                pf_anchor_applied: false,
                pf_token: None,
                routes_applied: false,
                active: true,
            };
            assert!(guard.is_active());
        }

        let after_drop = fs::read_to_string(&path).expect("read after drop");
        assert_eq!(after_drop, original);
        assert_ne!(after_drop, applied);
        assert!(!after_drop.contains(BLINDVPN_HOSTS_START));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn macos_route_plan_fails_closed_without_gateway_or_ipv6_mtu_and_detects_stale_dns() {
        let mut cfg = MacosTunNetConfig::default();
        cfg.vpn_endpoint_ip = "203.0.113.10".to_owned();
        cfg.vpn_port = 443;

        let ok_plan = build_macos_route_plan(&cfg, Some("192.168.1.1"));
        let no_gw_plan = build_macos_route_plan(&cfg, None);
        assert!(ok_plan.is_ok());
        assert_eq!(no_gw_plan, Err(VpnError::InvalidInput));
        assert_ne!(ok_plan.is_ok(), no_gw_plan.is_ok());

        let mut low_mtu = cfg.clone();
        low_mtu.mtu = 1279;
        assert_eq!(
            build_macos_route_plan(&low_mtu, Some("192.168.1.1")),
            Err(VpnError::InvalidInput)
        );
        let mut min_mtu = cfg;
        min_mtu.mtu = 1280;
        assert!(build_macos_route_plan(&min_mtu, Some("192.168.1.1")).is_ok());

        let stale = vec!["10.66.0.1".to_owned()];
        let normal = vec!["1.1.1.1".to_owned()];
        let mixed = vec!["10.66.0.1".to_owned(), "1.1.1.1".to_owned()];
        let empty_dhcp = vec!["Empty".to_owned()];
        assert!(should_reset_stale_vpn_dns(&stale, "10.66.0.1"));
        assert!(!should_reset_stale_vpn_dns(&normal, "10.66.0.1"));
        assert!(!should_reset_stale_vpn_dns(&mixed, "10.66.0.1"));
        assert!(!should_reset_stale_vpn_dns(&empty_dhcp, "10.66.0.1"));
        assert!(!should_reset_stale_vpn_dns(&[], "10.66.0.1"));
        assert_ne!(
            should_reset_stale_vpn_dns(&stale, "10.66.0.1"),
            should_reset_stale_vpn_dns(&normal, "10.66.0.1")
        );
    }
}
