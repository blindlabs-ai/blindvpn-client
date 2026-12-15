#![forbid(unsafe_code)]

//! Windows Layer-3 Wintun route, DNS, Windows Defender Firewall kill-switch
//! (`BlindVPN-KS-*`) planners, and RAII teardown guard.
//!
//! Pure 7-bit ASCII, zero external crates, `#![forbid(unsafe_code)]`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "windows")]
use std::process::{Command, Stdio};

use crate::vpn_l3_proto::{
    tun_ipv6_from_ipv4, KillSwitchMode, L3SessionParams, DEFAULT_CLIENT_DNS_IPV4, DEFAULT_L3_MTU,
    DEFAULT_L3_UDP_PORT,
};
use crate::VpnError;

/// Default Windows Wintun adapter name used by BlindVPN.
pub const DEFAULT_WINDOWS_TUN_IFACE: &str = "BlindVPN";

/// Ordered Windows Defender Firewall kill-switch rule names managed by BlindVPN.
pub const WINDOWS_KS_RULE_NAMES: [&str; 16] = [
    "BlindVPN-KS-Allow-Loopback",
    "BlindVPN-KS-Allow-Loopback-IPv6",
    "BlindVPN-KS-Allow-Tun-Iface",
    "BlindVPN-KS-Allow-Tun-Iface-IPv6",
    "BlindVPN-KS-Allow-Tun-DNS-UDP",
    "BlindVPN-KS-Allow-Tun-DNS-TCP",
    "BlindVPN-KS-Allow-Endpoint-UDP",
    "BlindVPN-KS-Allow-Endpoint-TCP",
    "BlindVPN-KS-Allow-DHCP",
    "BlindVPN-KS-Block-DNS-UDP",
    "BlindVPN-KS-Block-DNS-TCP",
    "BlindVPN-KS-Block-DNS-IPv6-UDP",
    "BlindVPN-KS-Block-DNS-IPv6-TCP",
    "BlindVPN-KS-Block-Leak-UDP",
    "BlindVPN-KS-Block-Leak-TCP",
    "BlindVPN-KS-Block-Leak-IPv6",
];

/// Windows OS Wintun routing, DNS, and Defender Firewall kill-switch parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsTunNetConfig {
    pub iface_name: String,
    pub assigned_ipv4: [u8; 4],
    pub assigned_ipv6: [u8; 16],
    pub dns_ipv4: [u8; 4],
    pub mtu: u16,
    pub vpn_endpoint_ip: String,
    pub vpn_port: u16,
    pub kill_switch_mode: KillSwitchMode,
}

impl WindowsTunNetConfig {
    pub fn from_session(
        iface_name: &str,
        vpn_endpoint_ip: &str,
        vpn_port: u16,
        params: &L3SessionParams,
    ) -> Self {
        Self {
            iface_name: iface_name.to_owned(),
            assigned_ipv4: params.assigned_ipv4,
            assigned_ipv6: tun_ipv6_from_ipv4(params.assigned_ipv4),
            dns_ipv4: params.dns_ipv4,
            mtu: params.mtu,
            vpn_endpoint_ip: vpn_endpoint_ip.to_owned(),
            vpn_port,
            kill_switch_mode: KillSwitchMode::Off,
        }
    }
}

impl Default for WindowsTunNetConfig {
    fn default() -> Self {
        let assigned_ipv4 = [10, 66, 0, 2];
        Self {
            iface_name: DEFAULT_WINDOWS_TUN_IFACE.to_owned(),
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

/// Validates a Windows Wintun adapter name against command/netsh injection.
/// Accepts strictly 1..=32 ASCII `[a-zA-Z0-9_-]` starting with alphanumeric.
pub fn validate_windows_iface(iface: &str) -> Result<&str, VpnError> {
    let bytes = iface.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(VpnError::InvalidInput);
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(VpnError::InvalidInput);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(VpnError::InvalidInput);
    }
    if iface.eq_ignore_ascii_case("lo") || iface.eq_ignore_ascii_case("loopback") {
        return Err(VpnError::InvalidInput);
    }
    Ok(iface)
}

/// Validates a strict unicast IPv4 endpoint/gateway string with zero whitespace
/// or shell/netsh metacharacters.
pub fn validate_ipv4_endpoint(raw: &str) -> Result<Ipv4Addr, VpnError> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err(VpnError::InvalidInput);
    }
    let ip: Ipv4Addr = raw.parse().map_err(|_| VpnError::InvalidInput)?;
    check_usable_ipv4(ip)
}

/// Validates a strict unicast IPv4 or IPv6 endpoint string with zero
/// whitespace, zone IDs, brackets, or shell/netsh metacharacters.
pub fn validate_windows_endpoint(raw: &str) -> Result<IpAddr, VpnError> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
    {
        return Err(VpnError::InvalidInput);
    }
    if raw.contains('.') && !raw.contains(':') {
        return validate_ipv4_endpoint(raw).map(IpAddr::V4);
    }
    if raw.contains(':') {
        let ip: Ipv6Addr = raw.parse().map_err(|_| VpnError::InvalidInput)?;
        return check_usable_ipv6(ip).map(IpAddr::V6);
    }
    Err(VpnError::InvalidInput)
}

fn check_usable_ipv4(ip: Ipv4Addr) -> Result<Ipv4Addr, VpnError> {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(VpnError::InvalidInput);
    }
    Ok(ip)
}

fn check_usable_ipv6(ip: Ipv6Addr) -> Result<Ipv6Addr, VpnError> {
    let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() || is_link_local {
        return Err(VpnError::InvalidInput);
    }
    Ok(ip)
}

/// Parses `route PRINT 0.0.0.0` stdout and returns the lowest-metric active
/// default IPv4 route `(gateway_ip, interface_ip)`.
pub fn parse_windows_route_print(stdout: &str) -> Option<(String, String)> {
    let mut best: Option<(u32, String, String)> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("Persistent Routes:") {
            break;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() != 5 {
            continue;
        }
        if tokens[0] != "0.0.0.0" || tokens[1] != "0.0.0.0" {
            continue;
        }
        let Ok(gw) = tokens[2].parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(iface_ip) = tokens[3].parse::<Ipv4Addr>() else {
            continue;
        };
        if check_usable_ipv4(gw).is_err() || check_usable_ipv4(iface_ip).is_err() {
            continue;
        }
        let Ok(metric) = tokens[4].parse::<u32>() else {
            continue;
        };
        let replace = match best {
            None => true,
            Some((best_metric, _, _)) => metric < best_metric,
        };
        if replace {
            best = Some((metric, gw.to_string(), iface_ip.to_string()));
        }
    }
    best.map(|(_, gw, iface_ip)| (gw, iface_ip))
}

fn cmd_step(program: &str, args: &[&str]) -> (String, Vec<String>) {
    (
        program.to_owned(),
        args.iter().map(|s| (*s).to_owned()).collect(),
    )
}

fn fw_add_rule(args: &[&str]) -> (String, Vec<String>) {
    let mut full = Vec::with_capacity(4 + args.len());
    full.push("advfirewall".to_owned());
    full.push("firewall".to_owned());
    full.push("add".to_owned());
    full.push("rule".to_owned());
    for a in args {
        full.push((*a).to_owned());
    }
    ("netsh".to_owned(), full)
}

const fn cidr_v4(octets: [u8; 4], prefix: u8) -> (u32, u32) {
    if prefix == 0 {
        return (0, u32::MAX);
    }
    let mask = !0u32 << (32 - prefix);
    let lo = u32::from_be_bytes(octets) & mask;
    (lo, lo | !mask)
}

const fn cidr_v6(base: u128, prefix: u8) -> (u128, u128) {
    if prefix == 0 {
        return (0, u128::MAX);
    }
    let mask = !0u128 << (128 - prefix);
    let lo = base & mask;
    (lo, lo | !mask)
}

fn complement_intervals(
    domain_lo: u128,
    domain_hi: u128,
    excluded: &[(u128, u128)],
) -> Vec<(u128, u128)> {
    if domain_lo > domain_hi {
        return Vec::new();
    }
    let mut bounded: Vec<(u128, u128)> = excluded
        .iter()
        .filter_map(|&(a, b)| {
            let lo = a.min(b);
            let hi = a.max(b);
            if hi < domain_lo || lo > domain_hi {
                None
            } else {
                Some((lo.max(domain_lo), hi.min(domain_hi)))
            }
        })
        .collect();
    bounded.sort_unstable();

    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(bounded.len());
    for (lo, hi) in bounded {
        if let Some(last) = merged.last_mut() {
            if lo <= last.1.saturating_add(1) {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
        }
        merged.push((lo, hi));
    }

    let mut out = Vec::new();
    let mut cursor = domain_lo;
    for (lo, hi) in merged {
        if cursor < lo {
            out.push((cursor, lo - 1));
        }
        if hi >= domain_hi {
            return out;
        }
        cursor = hi + 1;
    }
    if cursor <= domain_hi {
        out.push((cursor, domain_hi));
    }
    out
}

fn format_complement_ranges<F>(
    domain_lo: u128,
    domain_hi: u128,
    excluded: &[(u128, u128)],
    fmt_ip: F,
) -> String
where
    F: Fn(u128) -> String,
{
    let intervals = complement_intervals(domain_lo, domain_hi, excluded);
    let mut parts = Vec::with_capacity(intervals.len());
    for (lo, hi) in intervals {
        let a = fmt_ip(lo);
        if lo == hi {
            parts.push(a);
        } else {
            let b = fmt_ip(hi);
            parts.push(format!("{a}-{b}"));
        }
    }
    parts.join(",")
}

fn ipv4_complement_ranges(excluded: &[(u32, u32)]) -> String {
    let lifted: Vec<(u128, u128)> = excluded
        .iter()
        .map(|&(lo, hi)| (u128::from(lo), u128::from(hi)))
        .collect();
    format_complement_ranges(0, u128::from(u32::MAX), &lifted, |val| {
        Ipv4Addr::from(val as u32).to_string()
    })
}

fn ipv6_complement_ranges(
    domain_lo: u128,
    domain_hi: u128,
    excluded: &[(u128, u128)],
) -> String {
    format_complement_ranges(domain_lo, domain_hi, excluded, |val| {
        Ipv6Addr::from(val).to_string()
    })
}

struct ValidatedWindowsParams<'a> {
    iface: &'a str,
    endpoint: IpAddr,
    ip_v4: Ipv4Addr,
    ip_v6: Ipv6Addr,
    dns_v4: Ipv4Addr,
}

fn validate_windows_net_config(cfg: &WindowsTunNetConfig) -> Result<ValidatedWindowsParams<'_>, VpnError> {
    let iface = validate_windows_iface(&cfg.iface_name)?;
    let endpoint = validate_windows_endpoint(&cfg.vpn_endpoint_ip)?;
    if cfg.mtu < 576 || cfg.mtu > 9000 || cfg.vpn_port == 0 {
        return Err(VpnError::InvalidInput);
    }
    let ip_v4 = check_usable_ipv4(Ipv4Addr::from(cfg.assigned_ipv4))?;
    let ip_v6 = check_usable_ipv6(Ipv6Addr::from(cfg.assigned_ipv6))?;
    let dns_v4 = check_usable_ipv4(Ipv4Addr::from(cfg.dns_ipv4))?;
    Ok(ValidatedWindowsParams {
        iface,
        endpoint,
        ip_v4,
        ip_v6,
        dns_v4,
    })
}

/// Builds Windows Defender Firewall kill-switch (`BlindVPN-KS-*`) commands for
/// the configured `KillSwitchMode`:
/// - `KillSwitchMode::Off`: returns an empty `Vec` (zero firewall rules installed).
/// - `KillSwitchMode::Standard`: blocks non-tunnel DNS (excluding loopback and
///   Tailscale MagicDNS) and public leaks while keeping LAN, Tailscale, DHCP,
///   loopback, and endpoint traffic open.
/// - `KillSwitchMode::StrictLockdown`: blocks all non-tunnel traffic including
///   LAN and Tailscale, excluding only loopback, VPN endpoint, and DHCP.
///
/// Every block rule explicitly scopes BOTH `localip=<complement>` and
/// `remoteip=<complement>` so Windows Defender's block-wins precedence never
/// overlaps tunnel traffic (`assigned_ipv4` / `assigned_ipv6`) or allowed paths.
pub fn plan_windows_killswitch_commands(
    cfg: &WindowsTunNetConfig,
) -> Result<Vec<(String, Vec<String>)>, VpnError> {
    let valid = validate_windows_net_config(cfg)?;
    if cfg.kill_switch_mode == KillSwitchMode::Off {
        return Ok(Vec::new());
    }

    let ip_v4_s = valid.ip_v4.to_string();
    let ip_v6_s = valid.ip_v6.to_string();
    let dns_v4_s = valid.dns_v4.to_string();
    let ep_s = valid.endpoint.to_string();

    let localip_tun_v4 = format!("localip={ip_v4_s}");
    let localip_tun_v6 = format!("localip={ip_v6_s}");
    let remote_dns_v4 = format!("remoteip={dns_v4_s}");
    let remote_ep = format!("remoteip={ep_s}");
    let ep_port_s = format!("remoteport={}", cfg.vpn_port);

    let loopback_v4 = cidr_v4([127, 0, 0, 0], 8);
    let ip_v4_u32 = u32::from(valid.ip_v4);
    let non_tun_local_v4 = format!(
        "localip={}",
        ipv4_complement_ranges(&[(ip_v4_u32, ip_v4_u32), loopback_v4])
    );

    let loopback_v6 = (1u128, 1u128);
    let ip_v6_u128 = u128::from(valid.ip_v6);
    let non_tun_local_v6 = format!(
        "localip={}",
        ipv6_complement_ranges(0, u128::MAX, &[(ip_v6_u128, ip_v6_u128), loopback_v6])
    );

    let magic_dns_v4 = u32::from(Ipv4Addr::new(100, 100, 100, 100));
    let magic_dns_v6 = u128::from(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x0053));

    let dns_block_remote_v4 = match cfg.kill_switch_mode {
        KillSwitchMode::Off => unreachable!(),
        KillSwitchMode::Standard => format!(
            "remoteip={}",
            ipv4_complement_ranges(&[loopback_v4, (magic_dns_v4, magic_dns_v4)])
        ),
        KillSwitchMode::StrictLockdown => {
            format!("remoteip={}", ipv4_complement_ranges(&[loopback_v4]))
        }
    };

    let dns_block_remote_v6 = match cfg.kill_switch_mode {
        KillSwitchMode::Off => unreachable!(),
        KillSwitchMode::Standard => format!(
            "remoteip={}",
            ipv6_complement_ranges(0, u128::MAX, &[loopback_v6, (magic_dns_v6, magic_dns_v6)])
        ),
        KillSwitchMode::StrictLockdown => {
            format!("remoteip={}", ipv6_complement_ranges(0, u128::MAX, &[loopback_v6]))
        }
    };

    let mut leak_excl_v4 = vec![loopback_v4, (u32::MAX, u32::MAX)];
    if let IpAddr::V4(ep_v4) = valid.endpoint {
        let ep_u32 = u32::from(ep_v4);
        leak_excl_v4.push((ep_u32, ep_u32));
    }
    if cfg.kill_switch_mode == KillSwitchMode::Standard {
        leak_excl_v4.extend_from_slice(&[
            cidr_v4([10, 0, 0, 0], 8),
            cidr_v4([172, 16, 0, 0], 12),
            cidr_v4([192, 168, 0, 0], 16),
            cidr_v4([169, 254, 0, 0], 16),
            cidr_v4([100, 64, 0, 0], 10),
            cidr_v4([224, 0, 0, 0], 4),
        ]);
    }
    let leak_block_remote_v4 = format!("remoteip={}", ipv4_complement_ranges(&leak_excl_v4));

    let leak_block_remote_v6 = match cfg.kill_switch_mode {
        KillSwitchMode::Off => unreachable!(),
        KillSwitchMode::Standard => {
            let (pub_lo, pub_hi) = cidr_v6(0x2000u128 << 112, 3);
            let mut excl_v6 = Vec::new();
            if let IpAddr::V6(ep_v6) = valid.endpoint {
                let ep_u128 = u128::from(ep_v6);
                excl_v6.push((ep_u128, ep_u128));
            }
            format!(
                "remoteip={}",
                ipv6_complement_ranges(pub_lo, pub_hi, &excl_v6)
            )
        }
        KillSwitchMode::StrictLockdown => {
            let mut excl_v6 = vec![loopback_v6];
            if let IpAddr::V6(ep_v6) = valid.endpoint {
                let ep_u128 = u128::from(ep_v6);
                excl_v6.push((ep_u128, ep_u128));
            }
            format!(
                "remoteip={}",
                ipv6_complement_ranges(0, u128::MAX, &excl_v6)
            )
        }
    };

    let mut rules = Vec::with_capacity(WINDOWS_KS_RULE_NAMES.len());
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Allow-Loopback",
        "dir=out",
        "action=allow",
        "remoteip=127.0.0.0/8",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Allow-Loopback-IPv6",
        "dir=out",
        "action=allow",
        "remoteip=::1/128",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Allow-Tun-Iface",
        "dir=out",
        "action=allow",
        &localip_tun_v4,
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Allow-Tun-Iface-IPv6",
        "dir=out",
        "action=allow",
        &localip_tun_v6,
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Allow-Tun-DNS-UDP",
        "dir=out",
        "action=allow",
        "protocol=UDP",
        &localip_tun_v4,
        &remote_dns_v4,
        "remoteport=53",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Allow-Tun-DNS-TCP",
        "dir=out",
        "action=allow",
        "protocol=TCP",
        &localip_tun_v4,
        &remote_dns_v4,
        "remoteport=53",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Allow-Endpoint-UDP",
        "dir=out",
        "action=allow",
        "protocol=UDP",
        &remote_ep,
        &ep_port_s,
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Allow-Endpoint-TCP",
        "dir=out",
        "action=allow",
        "protocol=TCP",
        &remote_ep,
        "remoteport=443",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Allow-DHCP",
        "dir=out",
        "action=allow",
        "protocol=UDP",
        "localport=68",
        "remoteport=67",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Block-DNS-UDP",
        "dir=out",
        "action=block",
        "protocol=UDP",
        &non_tun_local_v4,
        &dns_block_remote_v4,
        "remoteport=53,853",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Block-DNS-TCP",
        "dir=out",
        "action=block",
        "protocol=TCP",
        &non_tun_local_v4,
        &dns_block_remote_v4,
        "remoteport=53,853",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Block-DNS-IPv6-UDP",
        "dir=out",
        "action=block",
        "protocol=UDP",
        &non_tun_local_v6,
        &dns_block_remote_v6,
        "remoteport=53,853",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Block-DNS-IPv6-TCP",
        "dir=out",
        "action=block",
        "protocol=TCP",
        &non_tun_local_v6,
        &dns_block_remote_v6,
        "remoteport=53,853",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Block-Leak-UDP",
        "dir=out",
        "action=block",
        "protocol=UDP",
        &non_tun_local_v4,
        &leak_block_remote_v4,
        "remoteport=1-66,68-65535",
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Block-Leak-TCP",
        "dir=out",
        "action=block",
        "protocol=TCP",
        &non_tun_local_v4,
        &leak_block_remote_v4,
        "enable=yes",
        "profile=any",
    ]));
    rules.push(fw_add_rule(&[
        "name=BlindVPN-KS-Block-Leak-IPv6",
        "dir=out",
        "action=block",
        &non_tun_local_v6,
        &leak_block_remote_v6,
        "enable=yes",
        "profile=any",
    ]));
    Ok(rules)
}

/// Builds the exact deterministic `(program, args)` command plan for:
/// (a) anti-loop endpoint host route via `orig_gw` before split default routes,
/// (b) static Wintun adapter IPv4 address,
/// (c) Wintun MTU configuration,
/// (d) Wintun static DNS server configuration,
/// (e) dual-stack IPv4 (`0.0.0.0/1`, `128.0.0.0/1`) and IPv6 (`assigned_ipv6/64`,
///     `::/1`, `8000::/1`) split default routes,
/// (f) `BlindVPN-KS-*` Windows Defender Firewall kill-switch rules (empty when
///     `kill_switch_mode == KillSwitchMode::Off`).
pub fn build_windows_netsh_plan(
    cfg: &WindowsTunNetConfig,
    orig_gw: Option<&str>,
) -> Result<Vec<(String, Vec<String>)>, VpnError> {
    let valid = validate_windows_net_config(cfg)?;
    let gw_opt = match orig_gw {
        Some(raw) => Some(validate_ipv4_endpoint(raw)?),
        None => None,
    };

    let iface = valid.iface;
    let ip_s = valid.ip_v4.to_string();
    let ip6_s = valid.ip_v6.to_string();
    let dns_s = valid.dns_v4.to_string();
    let mtu_arg = format!("mtu={}", cfg.mtu);
    let iface_name_arg = format!("name={iface}");
    let addr_arg = format!("addr={ip_s}");
    let dns_arg = format!("addr={dns_s}");
    let v6_iface_arg = format!("interface={iface}");
    let v6_addr_arg = format!("address={ip6_s}/64");

    let mut plan = Vec::with_capacity(10 + WINDOWS_KS_RULE_NAMES.len());

    // (a) Anti-loop endpoint bypass host route MUST precede split default routes.
    if let (Some(gw), IpAddr::V4(ep_v4)) = (gw_opt, valid.endpoint) {
        let ep_s = ep_v4.to_string();
        let gw_s = gw.to_string();
        plan.push(cmd_step(
            "route",
            &["ADD", &ep_s, "MASK", "255.255.255.255", &gw_s, "METRIC", "5"],
        ));
    }

    // (b) Static IPv4 address on Wintun adapter.
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ip",
            "set",
            "address",
            &iface_name_arg,
            "source=static",
            &addr_arg,
            "mask=255.255.255.0",
        ],
    ));

    // (c) MTU on Wintun adapter.
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            iface,
            &mtu_arg,
            "store=active",
        ],
    ));

    // (d) Tunnel DNS server on Wintun adapter + low interface metric 5 + SMHNR disable.
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ip",
            "set",
            "dns",
            &iface_name_arg,
            "source=static",
            &dns_arg,
            "validate=no",
        ],
    ));
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ipv4",
            "set",
            "interface",
            &v6_iface_arg,
            "metric=5",
        ],
    ));
    plan.push(cmd_step(
        "reg",
        &[
            "add",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "/v",
            "DisableSmartNameResolution",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ],
    ));

    // (e) Dual-stack split-default routes routing all IPv4+IPv6 traffic into the tunnel.
    plan.push(cmd_step(
        "route",
        &["ADD", "0.0.0.0", "MASK", "128.0.0.0", &dns_s, "METRIC", "5"],
    ));
    plan.push(cmd_step(
        "route",
        &["ADD", "128.0.0.0", "MASK", "128.0.0.0", &dns_s, "METRIC", "5"],
    ));
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ipv6",
            "set",
            "address",
            &v6_iface_arg,
            &v6_addr_arg,
            "store=active",
        ],
    ));
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ipv6",
            "add",
            "route",
            "prefix=::/1",
            &v6_iface_arg,
            "nexthop=::",
            "metric=5",
            "store=active",
        ],
    ));
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ipv6",
            "add",
            "route",
            "prefix=8000::/1",
            &v6_iface_arg,
            "nexthop=::",
            "metric=5",
            "store=active",
        ],
    ));

    // (f) Windows Defender Firewall kill-switch rules (BlindVPN-KS-*).
    plan.extend(plan_windows_killswitch_commands(cfg)?);

    Ok(plan)
}

/// Builds the deterministic Windows teardown command plan deleting all
/// `BlindVPN-KS-*` firewall rules, removing IPv4+IPv6 split/host routes,
/// resetting DNS on `iface_name`, and running `ipconfig /flushdns`.
pub fn build_windows_teardown_plan(
    cfg: &WindowsTunNetConfig,
    had_endpoint_host_route: bool,
) -> Result<Vec<(String, Vec<String>)>, VpnError> {
    let iface = validate_windows_iface(&cfg.iface_name)?;
    let endpoint = validate_windows_endpoint(&cfg.vpn_endpoint_ip)?;
    let iface_name_arg = format!("name={iface}");
    let v6_iface_arg = format!("interface={iface}");

    let mut plan = Vec::with_capacity(WINDOWS_KS_RULE_NAMES.len() + 7);
    for rule_name in WINDOWS_KS_RULE_NAMES {
        let name_arg = format!("name={rule_name}");
        plan.push(cmd_step(
            "netsh",
            &["advfirewall", "firewall", "delete", "rule", &name_arg],
        ));
    }
    plan.push(cmd_step(
        "route",
        &["DELETE", "0.0.0.0", "MASK", "128.0.0.0"],
    ));
    plan.push(cmd_step(
        "route",
        &["DELETE", "128.0.0.0", "MASK", "128.0.0.0"],
    ));
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ipv6",
            "delete",
            "route",
            "prefix=::/1",
            &v6_iface_arg,
            "store=active",
        ],
    ));
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ipv6",
            "delete",
            "route",
            "prefix=8000::/1",
            &v6_iface_arg,
            "store=active",
        ],
    ));
    if had_endpoint_host_route {
        if let IpAddr::V4(ep_v4) = endpoint {
            let ep_s = ep_v4.to_string();
            plan.push(cmd_step(
                "route",
                &["DELETE", &ep_s, "MASK", "255.255.255.255"],
            ));
        }
    }
    plan.push(cmd_step(
        "netsh",
        &["interface", "ip", "set", "dns", &iface_name_arg, "source=dhcp"],
    ));
    plan.push(cmd_step(
        "netsh",
        &[
            "interface",
            "ipv4",
            "set",
            "interface",
            &v6_iface_arg,
            "metric=automatic",
        ],
    ));
    plan.push(cmd_step(
        "reg",
        &[
            "delete",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "/v",
            "DisableSmartNameResolution",
            "/f",
        ],
    ));
    plan.push(cmd_step("ipconfig", &["/flushdns"]));
    Ok(plan)
}

/// RAII guard holding active Windows Wintun routes, DNS, and Defender Firewall
/// `BlindVPN-KS-*` kill-switch rules. Dropping rolls everything back cleanly.
pub struct WindowsTunRouteGuard {
    config: WindowsTunNetConfig,
    had_endpoint_host_route: bool,
    applied_any: bool,
    active: bool,
}

impl WindowsTunRouteGuard {
    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn config(&self) -> &WindowsTunNetConfig {
        &self.config
    }
}

impl Drop for WindowsTunRouteGuard {
    fn drop(&mut self) {
        let _ = teardown_windows_tun_routes(self);
    }
}

#[cfg(target_os = "windows")]
fn run_windows_cmd(program: &str, args: &[String]) -> Result<(), VpnError> {
    let mut cmd = Command::new(program);
    crate::hide_windows_console(&mut cmd);
    let out = cmd
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| VpnError::IoError(format!("{program} exec failed: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if err.trim().is_empty() {
            stdout.trim()
        } else {
            err.trim()
        };
        return Err(VpnError::IoError(format!(
            "{program} {} failed: {detail}",
            args.join(" ")
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn discover_windows_default_gw() -> Option<String> {
    let mut cmd = Command::new("route");
    crate::hide_windows_console(&mut cmd);
    let out = cmd
        .args(["PRINT", "0.0.0.0"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_windows_route_print(&stdout).map(|(gw, _)| gw)
}

/// Applies Windows Wintun IP/MTU/DNS, anti-loop endpoint route, split default
/// routes, and `BlindVPN-KS-*` Windows Defender Firewall kill-switch rules.
/// Rolls back cleanly on any failure and returns an RAII `WindowsTunRouteGuard`.
pub fn apply_windows_tun_routes(
    cfg: &WindowsTunNetConfig,
) -> Result<WindowsTunRouteGuard, VpnError> {
    let _ = validate_windows_net_config(cfg)?;

    #[cfg(not(target_os = "windows"))]
    {
        Err(VpnError::UnsupportedPlatform)
    }

    #[cfg(target_os = "windows")]
    {
        let orig_gw = discover_windows_default_gw();
        let plan = build_windows_netsh_plan(cfg, orig_gw.as_deref())?;
        let mut guard = WindowsTunRouteGuard {
            config: cfg.clone(),
            had_endpoint_host_route: orig_gw.is_some(),
            applied_any: false,
            active: true,
        };
        for (prog, args) in &plan {
            if let Err(err) = run_windows_cmd(prog, args) {
                let _ = teardown_windows_tun_routes(&mut guard);
                return Err(err);
            }
            guard.applied_any = true;
        }
        let _ = run_windows_cmd("ipconfig", &["/flushdns".to_owned()]);
        Ok(guard)
    }
}

/// Idempotently removes all `BlindVPN-KS-*` firewall rules, deletes split and
/// endpoint bypass routes, resets DNS, and runs `ipconfig /flushdns`.
pub fn teardown_windows_tun_routes(guard: &mut WindowsTunRouteGuard) -> Result<(), VpnError> {
    if !guard.active {
        return Ok(());
    }
    guard.active = false;
    if !guard.applied_any {
        return Ok(());
    }
    guard.applied_any = false;

    let plan = build_windows_teardown_plan(&guard.config, guard.had_endpoint_host_route)?;
    #[cfg(target_os = "windows")]
    {
        let mut first_err: Option<VpnError> = None;
        for (prog, args) in &plan {
            let best_effort = prog == "reg"
                || (prog == "netsh"
                    && (args.first().map(String::as_str) == Some("advfirewall")
                        || (args.len() >= 3
                            && args[0] == "interface"
                            && args[1] == "ipv4"
                            && args[2] == "set"
                            && args.get(3).map(String::as_str) == Some("interface"))
                        || (args.len() >= 3
                            && args[0] == "interface"
                            && args[1] == "ipv6"
                            && args[2] == "delete")));
            if let Err(e) = run_windows_cmd(prog, args) {
                if !best_effort && first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = plan;
        Ok(())
    }
}
