#![forbid(unsafe_code)]

//! macOS Layer-3 `utun` route, DNS, BSD `pf` kill-switch planners, and RAII
//! teardown guard.
//!
//! Pure 7-bit ASCII, zero external crates, `#![forbid(unsafe_code)]`.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::vpn_l3_proto::{
    format_ipv6, tun_ipv6_from_ipv4, KillSwitchMode, L3SessionParams, DEFAULT_CLIENT_DNS_IPV4,
    DEFAULT_L3_MTU, DEFAULT_L3_UDP_PORT,
};
use crate::VpnError;

/// macOS `pf` anchor name dedicated to the BlindVPN L3 kill-switch.
pub const MACOS_PF_ANCHOR: &str = "com.apple/blindvpn";

/// macOS `scutil` dynamic-store DNS key used to capture resolvers cleanly.
pub const MACOS_SCUTIL_DNS_KEY: &str = "State:/Network/Service/BlindVPN/DNS";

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

/// Parses `route -n get default` stdout into `(gateway, interface)`.
pub fn parse_macos_route_get(stdout: &str) -> (Option<String>, Option<String>) {
    let mut gateway: Option<String> = None;
    let mut interface: Option<String> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("gateway:") {
            if gateway.is_none() {
                let candidate = rest.trim();
                if let Ok(ip) = candidate.parse::<IpAddr>() {
                    if !ip.is_unspecified() && !ip.is_multicast() {
                        gateway = Some(ip.to_string());
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("interface:") {
            if interface.is_none() {
                let candidate = rest.trim();
                let valid = !candidate.is_empty()
                    && candidate.len() <= 16
                    && candidate.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
                    && candidate
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if valid {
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
    if cfg.mtu < 576 || cfg.mtu > 9000 || cfg.vpn_port == 0 {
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

    let mut plan: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(gw_raw) = orig_gw {
        let gw = validate_macos_ip(gw_raw)?;
        match (ep, gw) {
            (IpAddr::V4(ep4), IpAddr::V4(gw4)) => {
                plan.push((
                    "route".to_owned(),
                    vec![
                        "-n".to_owned(),
                        "add".to_owned(),
                        "-host".to_owned(),
                        ep4.to_string(),
                        gw4.to_string(),
                    ],
                ));
            }
            (IpAddr::V6(ep6), IpAddr::V6(gw6)) => {
                plan.push((
                    "route".to_owned(),
                    vec![
                        "-n".to_owned(),
                        "add".to_owned(),
                        "-host".to_owned(),
                        "-inet6".to_owned(),
                        ep6.to_string(),
                        gw6.to_string(),
                    ],
                ));
            }
            _ => return Err(VpnError::InvalidInput),
        }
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
        let prev = parse_macos_dns_servers(&cur_out);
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

    let mut guard = MacosTunRouteGuard {
        config: cfg.clone(),
        endpoint_host_route: if orig_gw.is_some() {
            Some(endpoint)
        } else {
            None
        },
        saved_dns_services: Vec::new(),
        scutil_dns_applied: false,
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
